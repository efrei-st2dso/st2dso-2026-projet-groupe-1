# Chaîne DevSecOps

## Architecture de production

![Architecture ECS Express, accès, pipeline et alertes Portelune](architecture.svg)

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

| Exigence | Étape | Détecte ou vérifie | Action | Pourquoi |
|---|---|---|---|---|
| E1 | PR et production | Absence de revue indépendante, check manquant, auto-approbation | Bloque | Une personne ne peut franchir seule la revue et la production |
| E2 | Publication, déploiement, audit | Sujet et audience OIDC hors périmètre, transmission de rôle inattendue | Bloque | Limite les droits au contexte requis et évite les clés AWS CI |
| E3 | Publication et après déploiement | Écart entre l’image locale et ECR ou entre ECR et les tâches actives | Bloque | Relie ce qui tourne au code et au SBOM |
| E4 | PR | CVE critique du verrou et scanner indisponible | Bloque | Détecte avant fusion sur la surface Python |
| E4 | Image | CVE critique du système ou des bibliothèques et scanner indisponible | Bloque | Couvre l’image effectivement publiée avec ses paquets OS |
| E4 | ECR | Nouvelle CVE critique affectant une image du dépôt | Alerte continue | L’information peut arriver après publication |
| E5 | Avant apply | Bucket public, ACL, chiffrement ou TLS affaiblis, suppression ou remplacement | Bloque | Contrôle la valeur effective du plan qui serait appliqué |
| E5 | Exploitation | Écart de sécurité et modifications hors pipeline | Alerte Config/CSPM et audit quotidien | Les deux détecteurs ont des périmètres complémentaires. CloudTrail permet l’attribution |
| E6 | Application | Tentative de lecture d’un dossier assigné à un autre agent | Refus et alerte | Le contrôle métier différencie un accès inter-agents d’une URL inconnue |
| Rétention | Exploitation | Pièces échues, échec de suppression ou d’invocation | Purge et nouvelle tentative toutes les quinze minutes | L’échéance est conservée jusqu’au succès. SNS signale les échecs |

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

Le SBOM CycloneDX est stocké dans le bucket S3 de state, sous `production/sboms/`, avec son hash dans le manifeste. Chaque tâche vérifiée est taguée `ImageDigest` et `SBOMArn`, qui relie directement la tâche à son SBOM. La révision, le manifeste et la preuve des tâches sont attachés au [run de livraison](https://github.com/efrei-st2dso/st2dso-2026-projet-groupe-1/actions/workflows/release.yml). Les validations humaines, la réception SNS, le premier digest vérifié, les résultats du contrôle de dérive et la durée du parcours complet sont renseignés après observation.

## Exercice de réponse en 72 h

1. Relever en UTC l’heure de publication de l’avis et le signal reçu par les deux référents. Le titulaire prend en charge, le suppléant assure le relais et la couverture du week-end.
2. Comparer les digests de l’événement Inspector avec production/release.json et les tâches ECS. Identifier la dépendance et vérifier la version corrigée chez l’éditeur.
3. Corriger la dépendance ou la retirer. Pousser une PR et faire passer les tests, le scan et l’approbation habituelle.
4. Capturer l’heure de vérification ECS du digest corrigé et calculer la durée depuis la publication. Conserver l’avis, le finding et les liens PR/run. Si le service ne peut plus être livré dans le délai, escalader au responsable et documenter la réduction du risque.

## Démo préparée

Le [support PDF](support-soutenance.pdf) tient dans les cinq minutes de présentation. La [vidéo de secours](demo-secours.mp4) montre en 1 min 12 le parcours local avec deux identités simulées, la pièce fictive et les refus Terraform et Trivy.

Le scénario de 3 minutes utilise un PDF fictif. L’agent A crée le dossier, un navigateur candidat dépose le PDF, puis l’agent A consulte la pièce. L’agent B reçoit un refus sur ce dossier. Le contrôle présenté part du run déjà exécuté, de son digest ou de l’alerte reçue. Le plan dangereux et la CVE critique restent disponibles en secours. Pour les questions, utiliser les cinq décisions et les résultats ci-dessus.
