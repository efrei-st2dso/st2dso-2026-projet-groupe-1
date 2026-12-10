# Chaîne DevSecOps

## Architecture de production

![Architecture de production : accès des utilisateurs, ECS Fargate, stockage, supervision et alertes](project-architecture.png)

*Les utilisateurs passent par la passerelle ECS Express et Cognito. La tâche Fargate lit et écrit DynamoDB et S3. Inspector, Config et les alarmes CloudWatch alimentent un unique topic SNS, qui prévient les administrateurs. L’encadré rouge regroupe les ressources enregistrées par AWS Config.*

GitHub Actions et le dépôt public fournissent la revue et les environnements de déploiement. AWS Paris rassemble le registre, le coffre et l’audit dans une région. ECS Express fournit Fargate et l’URL HTTPS avec un ALB géré. Les deux sous-réseaux publics évitent une passerelle NAT pour le prototype. Le groupe géré Express n’autorise l’entrée applicative que par l’ALB. La tâche de purge a son propre groupe sans règle entrante.

## Du commit à l’exploitation

```mermaid
flowchart LR
  A["Branche interne ou fork ESN"] --> B["PR · tests, validation Terraform, Trivy uv.lock"]
  B --> C["Revue indépendante et CI verte"]
  C --> D["Fusion par un salarié dans main"]
  D --> E["Construction unique, Trivy image + SBOM"]
  E --> F["OIDC publication · image ECR immuable"]
  F --> G["Environnement production · validation indépendante"]
  G --> H["OIDC déploiement · plan Terraform, politique puis apply"]
  H --> I["Tâches ECS · digest attendu et contrôle HTTPS"]
  I --> J["Manifeste, SBOM, preuve ECS et révision déployée"]
  J --> K["Plan quotidien en lecture seule"]
  I --> L["Inspector, Config/CSPM, CloudTrail et CloudWatch"]
  L --> M["SNS · titulaire et suppléant"]
```

## Comment fonctionne la CI

![Parcours d’un changement : PR, vérifications, approbation, déploiement par rôle OIDC](project-CICD.png)

*Une PR déclenche les vérifications. Une personne autorisée l’approuve. Après fusion, GitHub Actions obtient un rôle AWS par OIDC et déploie.*

Quatre workflows GitHub Actions, un par moment de la vie du code, et Dependabot. Aucun ne contient de secret : l’accès à AWS passe par OIDC et par un environnement GitHub propre à chaque rôle.

| Workflow | Déclencheur | Rôle AWS (environnement) | Ce qu’il garantit |
|---|---|---|---|
| [Pull request](../../.github/workflows/ci.yml) · check `Portelune CI` | PR vers `main` | Aucun | Le code, l’infrastructure déclarée et les dépendances passent les contrôles avant d’être fusionnés. Le check est obligatoire |
| [Livraison Portelune](../../.github/workflows/release.yml) · job `publish` | Fusion dans `main` | `portelune-ci-publish` (`publication`) | Une seule image est construite, scannée, publiée par digest avec son SBOM |
| [Livraison Portelune](../../.github/workflows/release.yml) · job `deploy` | Après `publish` | `portelune-ci-deploy` (`production`, approbation humaine) | Le plan exact est contrôlé, appliqué, puis les tâches ECS sont vérifiées et étiquetées |
| [Dérive Portelune](../../.github/workflows/drift.yml) | Chaque jour à 06 h 27 UTC | `portelune-ci-audit` (`audit`, lecture seule) | Ce qui tourne correspond encore au code déployé |
| [Preuves Portelune](../../.github/workflows/proofs.yml) | Manuel | Refus attendu (`oidc-verification`) | Les contrôles refusent bien ce qu’ils doivent refuser |
| [Dependabot](../../.github/dependabot.yml) | Chaque lundi, 06 h 00 Paris | Aucun | Les mises à jour arrivent en PR et passent la même CI |

Principes communs, vérifiés par les règles Rego sur les workflows :

- **Un contrôle qui ne peut pas conclure bloque.** Un scanner en erreur, un rapport sans paquet, un SBOM vide ou un contrôle ECS qui expire font échouer l’étape. Il n’y a pas de « passé faute de résultat ».
- **Les actions sont épinglées par SHA**, les droits sont minimaux au niveau du workflow, `id-token: write` n’est accordé que par job et seulement avec un environnement protégé, les `checkout` ne conservent pas le jeton, chaque job a un `timeout-minutes`.
- **Les preuves sont gardées.** Rapports Trivy, manifeste, SBOM, plan accepté et preuve ECS sont des artefacts (30 à 90 jours). Le dossier de la dernière livraison réussie est aussi dans S3.
- **Le résumé du run** (onglet Actions) affiche le plan Terraform (comptes et ressources touchées), le commit, le digest et la durée.

## Catalogue des contrôles

Chaque contrôle est décrit par ce qu’il fait, ce qu’il détecte, son effet (**bloque**, **alerte** ou **périodique**) et la façon dont on prouve qu’il fonctionne. Un contrôle sans preuve de refus ne compte pas : chaque ligne renvoie à un test, une fixture ou un run.

### Avant la fusion · check `Portelune CI`

| Contrôle | Ce qu’il fait et détecte | Effet | Comment on le prouve | Exigence |
|---|---|---|---|---|
| `ruff check` et `ruff format --check` | Analyse statique du Python (erreurs, imports, style) | Bloque | Exécuté à chaque PR. Version figée dans `uv.lock` | Qualité |
| `pytest` ([tests](../../tests)) | Accès par agent, lien de dépôt expiré, décision immuable, purge avec reprise ([test_coffre.py](../../tests/test_coffre.py)), barrière du plan ([test_plan.py](../../tests/test_plan.py)) | Bloque | Deux identités simulées et un stockage de test, sans accès AWS | E5, E6 |
| `terraform fmt` et `validate` | Syntaxe, formatage et cohérence des deux piles | Bloque | Exécuté à chaque PR avec `-backend=false` | E5 |
| **Checkov** (CKV_AWS_53 à 56) | Bucket S3 sans blocage d’ACL publiques, de politique publique, d’ignore des ACL ou de restriction des buckets publics | Bloque | Fixture [unsafe.tf](../../fixtures/checkov/unsafe/unsafe.tf) refusée sur CKV_AWS_54 par le workflow Preuves | E5 |
| **Conftest · Dockerfile** ([dockerfile.rego](../../policy/docker/dockerfile.rego)) | Image de base non épinglée par digest, tag `latest`, utilisateur root, `ADD`, script distant non vérifié, `sudo`, secret figé | Bloque | `conftest verify` exécute [dockerfile_test.rego](../../policy/docker/dockerfile_test.rego) | E3, E2 |
| **Conftest · workflows** ([workflows.rego](../../policy/github/workflows.rego)) | Action ou workflow réutilisable non épinglé par SHA, `pull_request_target`, `write-all`, `id-token: write` hors environnement protégé ou au niveau racine, `persist-credentials` oublié, donnée non fiable dans `run`, `timeout-minutes` absent | Bloque | `conftest verify` exécute [workflows_test.rego](../../policy/github/workflows_test.rego) | E1, E2 |
| **Conftest · Terraform** ([terraform.rego](../../policy/terraform/terraform.rego)) | Chiffrement, rétention, rotation KMS, TLS obligatoire, ECR mutable, DynamoDB sans sauvegarde ni protection, Cognito sans MFA, IAM générique, utilisateurs et clés IAM, entrée ouverte sur Internet, conteneur privilégié ou sans système de fichiers en lecture seule | Bloque | `conftest verify` exécute [terraform_test.rego](../../policy/terraform/terraform_test.rego). Fixture S3 dangereuse refusée par le workflow Preuves | E5, E2 |
| **Trivy · verrou** (`scan.sh lock`) | CVE critique dans `uv.lock`. Un rapport sans aucun paquet de `uv.lock` est refusé (le scan n’a rien lu) | Bloque | Fixture [fixtures/critical](../../fixtures/critical) refusée par le workflow Preuves (au moins une CVE critique) | E4 |

La PR est donc refusée si l’un de ces contrôles échoue, et le check `Portelune CI` est exigé par la protection de `main`.

### À la livraison · publication, approbation, déploiement

| Contrôle | Ce qu’il fait et détecte | Effet | Comment on le prouve | Exigence |
|---|---|---|---|---|
| Revue indépendante et approbation de production | Une personne seule ne franchit ni la fusion ni la mise en production | Bloque | [configure-github.sh](../../scripts/configure-github.sh) · [PR #1](https://github.com/efrei-st2dso/st2dso-2026-projet-groupe-1/pull/1) | E1 |
| Rôles OIDC par environnement | Un contexte hors périmètre ne peut pas obtenir de droits AWS | Bloque | Refus `AccessDenied` mesuré par [oidc-denial.sh](../../.github/ci/oidc-denial.sh) dans le workflow Preuves | E1, E2 |
| **Trivy · image** (`scan.sh image`) | CVE critique dans l’image construite, paquets système compris. Un rapport vide est refusé | Bloque | Debian 12 refusée (CVE-2025-7458, CVE-2023-45853), Debian 13 acceptée | E4 |
| **SBOM CycloneDX** | Inventaire des composants de l’image réellement scannée. Un SBOM invalide ou vide est refusé | Bloque | Fichier `sbom.cdx.json`, hash dans le manifeste | E3 |
| Publication par digest ([publish.sh](../../.github/ci/publish.sh)) | Écart entre l’image construite et celle du registre. Tag ECR immuable | Bloque | Le digest de configuration lu dans ECR doit égaler l’identifiant local | E3 |
| Contrôle du manifeste ([deploy.sh](../../.github/ci/deploy.sh)) | Commit, digest ou hash du SBOM qui diffèrent. `main` qui a avancé depuis la construction | Bloque | Vérifications en tête de `deploy.sh` | E3 |
| **Barrière du plan** ([check-plan.py](../../scripts/check-plan.py)) | Bucket public, ACL, chiffrement ou TLS affaiblis, destruction forcée, suppression ou remplacement du bucket, sur le plan exact à appliquer | Bloque | [test_plan.py](../../tests/test_plan.py). Hash du plan enregistré dans `plan-gate.txt` | E5 |
| Vérification ECS ([verify-ecs.sh](../../.github/ci/verify-ecs.sh)) | Une tâche ne tourne pas au digest attendu, `/health` en échec, étiquettes manquantes. Pose `ImageDigest`, `SBOMArn`, `GitCommit`, `PipelineRun` | Bloque | `ecs.json` du run : tâches, digests et étiquettes relus après pose | E3 |

### En exploitation · alertes et contrôles périodiques

| Contrôle | Ce qu’il fait et détecte | Effet | Comment on le prouve | Exigence |
|---|---|---|---|---|
| **Dependabot** | Mises à jour des actions, de `uv.lock`, des images de base et des providers Terraform, 7 jours de maturation | Propose une PR | Configuration versionnée, PR passant la CI | E4 |
| **Inspector** (scan continu ECR) | Nouvelle CVE critique affectant une image du dépôt, après publication | Alerte SNS | Règle EventBridge `portelune-image-critical`. Exercice SNS du 8 décembre | E4 |
| **Config** (5 règles S3) | Blocage public, lecture/écriture publique, chiffrement, TLS absents sur les buckets `Project=Portelune` | Alerte SNS | Essai TLS du 8 décembre : NON_COMPLIANT puis COMPLIANT | E5 |
| **Security Hub** (bonnes pratiques de base) | Écart de sécurité sur le bucket documentaire | Alerte SNS | Règle EventBridge `portelune-cspm-noncompliant` | E5 |
| **CloudTrail** | Qui a modifié quoi, y compris hors pipeline. Validation d’intégrité des journaux | Attribution | [Événement du 8 décembre](https://eu-west-3.console.aws.amazon.com/cloudtrail/home?region=eu-west-3#/events/b04ff28e-441f-4504-8e64-3d0b55764891) | E5 |
| **Dérive** ([drift.yml](../../.github/workflows/drift.yml)) | Plan en lecture seule depuis la révision déployée. Toute modification manuelle de la production | Périodique, échoue, liste les ressources et prévient sur Slack | Résumé du run quotidien. Message Slack avec lien vers le run | E5 |
| Refus entre agents ([app.py](../../portelune/app.py)) | Lecture d’un dossier assigné à un autre agent. Réponse 404, événement `case_access_denied` | Alerte SNS en une minute | [test_coffre.py](../../tests/test_coffre.py) · alarme `portelune-cross-agent-read` | E6 |
| Purge J+30 ([purge.py](../../portelune/purge.py)) | Pièces échues non supprimées, échec de suppression ou d’invocation | Relance toutes les 15 min, alerte SNS | Test de reprise après suppression partielle · alarmes `portelune-purge-failed` et `portelune-purge-dlq` | Rétention |

### Pourquoi plusieurs couches

Aucun contrôle ne couvre seul un risque. Les trois outils de lecture du code Terraform ont des rôles distincts : Checkov est un contrôle reconnu sur S3, Conftest porte les règles propres au projet (MFA, IAM, rétention, ECR…), la barrière du plan vérifie les **valeurs résolues** que ni l’un ni l’autre ne voient dans le HCL. Après le déploiement, Config et Security Hub regardent la configuration réelle, CloudTrail identifie l’auteur, et le plan quotidien compare la production au code.

### Prouver qu’un contrôle refuse vraiment

Un contrôle qui passe toujours serait pire qu’un absent. Le workflow **Preuves Portelune** (déclenchement manuel sur `main`) rejoue les refus attendus et échoue si un contrôle laisse passer :

| Job | Entrée volontairement dangereuse | Résultat exigé |
|---|---|---|
| `vulnerability` | `fixtures/critical` : verrou avec une dépendance vulnérable | Trivy sort en erreur et le rapport contient une CVE critique |
| `checkov-denial` | `fixtures/checkov/unsafe` : `block_public_policy` désactivé | Checkov refuse sur CKV_AWS_54, puis Conftest refuse la même ressource avec le message attendu |
| `oidc-denial` | Prise du rôle de production depuis `oidc-verification` | STS répond `AccessDenied` |

Ces fixtures ne sont jamais installées ni appliquées, et Dependabot ne les liste pas.

## Résultats et preuves

| Résultat vérifié | Contrôle | Traitement | Trace |
|---|---|---|---|
| PR ouverte et bloquée en attente de revue indépendante | E1 | Aucun bypass et environnement production réservé à main | [PR #1](https://github.com/efrei-st2dso/st2dso-2026-projet-groupe-1/pull/1) |
| Verrou applicatif analysé, 30 dépendances et 0 CVE critique | E4 | Analyse positive locale | [Commande CI](../../.github/ci/scan.sh) |
| Image Debian 12 refusée sur CVE-2025-7458 et CVE-2023-45853. Image Debian 13 analysée sans CVE critique et SBOM généré | E4 | Remplacement de la base sans dérogation | [Dockerfile](../../Dockerfile) |
| Verrou Django de test refusé, dont CVE-2020-7471 | E4 | Fixture isolée et jamais installée | [Workflow de preuves](../../.github/workflows/proofs.yml) |
| Checkov refuse une configuration Terraform avec block_public_policy désactivé (CKV_AWS_54) | E5 | Fixture isolée, aucun accès AWS requis | [Workflow de preuves](../../.github/workflows/proofs.yml) · [Fixture](../../fixtures/checkov/unsafe/unsafe.tf) |
| Conftest (Rego) refuse la même fixture S3 et bloque en PR tout Dockerfile non épinglé ou root, toute action non épinglée par SHA et toute ressource Terraform sans chiffrement, rétention, MFA ou avec IAM générique | E5 | Politiques versionnées et testées (`conftest verify`), aucun accès AWS requis | [Politiques](../../policy) · [Workflow de preuves](../../.github/workflows/proofs.yml) |
| Dependabot propose chaque lundi les mises à jour des actions, du verrou uv, des images de base et du provider AWS, avec 7 jours de délai de maturation | E4 | Les PR passent la même CI que les autres | [Configuration](../../.github/dependabot.yml) |
| Retrait de TLS sur un bucket de test vide et privé à 13 h 24 min 03 UTC le 8 décembre. Config a enregistré NON_COMPLIANT à 13 h 26 min 16 UTC | E5 | Politique TLS rétablie. Config a enregistré COMPLIANT à 13 h 32 min 53 UTC. CloudTrail attribue la modification à l’identité CLI | [Événement CloudTrail](https://eu-west-3.console.aws.amazon.com/cloudtrail/home?region=eu-west-3#/events/b04ff28e-441f-4504-8e64-3d0b55764891) |
| Exercice E4 accepté par SNS à 13 h 32 min 43 UTC le 8 décembre | E4 | Identifiant SNS 7be8790d-279d-551e-9c85-1a9f2ea1148b. Réception à relever auprès des destinataires | [Topic Portelune](https://eu-west-3.console.aws.amazon.com/sns/v3/home?region=eu-west-3#/topic/arn:aws:sns:eu-west-3:044854093149:portelune-alerts) |
| Dépôt sans compte, lien expiré, refus entre agents, décision J+30 et reprise après suppression partielle | E6 et rétention | Cas couverts par la suite locale | [Tests du coffre](../../tests/test_coffre.py) |

Le SBOM CycloneDX est stocké dans le bucket S3 de state, sous `production/sboms/`, avec son hash dans le manifeste. Chaque tâche vérifiée est taguée `ImageDigest`, `SBOMArn`, `GitCommit` et `PipelineRun`, qui relient directement la tâche à son image, son SBOM, son commit et le run qui l’a livrée. La révision, le manifeste et la preuve des tâches sont attachés au [run de livraison](https://github.com/efrei-st2dso/st2dso-2026-projet-groupe-1/actions/workflows/release.yml). Les validations humaines, la réception SNS, le premier digest vérifié, les résultats du contrôle de dérive et la durée du parcours complet sont renseignés après observation.

## Exercice de réponse en 72 h

1. Relever en UTC l’heure de publication de l’avis et le signal reçu par les deux référents. Le titulaire prend en charge, le suppléant assure le relais et la couverture du week-end.
2. Comparer les digests de l’événement Inspector avec production/release.json et les tâches ECS. Identifier la dépendance et vérifier la version corrigée chez l’éditeur.
3. Corriger la dépendance ou la retirer. Pousser une PR et faire passer les tests, le scan et l’approbation habituelle.
4. Capturer l’heure de vérification ECS du digest corrigé et calculer la durée depuis la publication. Conserver l’avis, le finding et les liens PR/run. Si le service ne peut plus être livré dans le délai, escalader au responsable et documenter la réduction du risque.

## Démo préparée

Le [support PDF](support-soutenance.pdf) tient dans les cinq minutes de présentation. La [vidéo de secours](demo-secours.mp4) montre en 1 min 12 le parcours local avec deux identités simulées, la pièce fictive et les refus Terraform et Trivy.

Le scénario de 3 minutes utilise un PDF fictif. L’agent A crée le dossier, un navigateur candidat dépose le PDF, puis l’agent A consulte la pièce. L’agent B reçoit un refus sur ce dossier. Le contrôle présenté part du run déjà exécuté, de son digest ou de l’alerte reçue. Le plan dangereux et la CVE critique restent disponibles en secours. Pour les questions, utiliser les cinq décisions et les résultats ci-dessus.
