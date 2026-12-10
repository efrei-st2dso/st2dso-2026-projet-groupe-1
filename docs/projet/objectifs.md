# Objectifs de sécurité E1 à E6

Cette page dit, pour chaque objectif, **ce qui le garantit**, **comment on le prouve** et **ce qui reste accepté**. Le détail de chaque contrôle (ce qu’il détecte, s’il bloque, comment on l’a testé) est dans [chaine.md](chaine.md). Les tests rejouables et les résultats observés sont dans [preuves.md](preuves.md). Les choix et leurs alternatives sont dans [decisions.md](decisions.md), les menaces visées dans [menaces.md](menaces.md).

| Objectif | Énoncé | Garantie principale | Preuve principale |
|---|---|---|---|
| E1 | Personne ne peut, seul, faire arriver du code en production | Revue indépendante obligatoire sur `main`, puis approbation de l’environnement `production` par une autre personne | Protection de `main` et environnement `production` posés par [configure-github.sh](../../scripts/configure-github.sh) |
| E2 | Aucun secret de production dans le dépôt ni connu d’un développeur | Rôles AWS par OIDC, clé de session générée par l’administrateur et lue par la seule tâche | [Refus OIDC](../../.github/workflows/proofs.yml), politique du secret, règles Rego |
| E3 | Savoir quel code, quelles dépendances et quel pipeline ont produit la version en production | Image immuable par digest, SBOM dans S3, étiquettes sur chaque tâche ECS | Étiquettes `ImageDigest`, `SBOMArn`, `GitCommit`, `PipelineRun` et `release.json` |
| E4 | CVE critique corrigée en production en moins de 72 h, week-end compris | Scan bloquant en PR et sur l’image, Dependabot, Inspector continu, alerte à deux personnes | [Preuve Trivy](../../.github/workflows/proofs.yml), alerte SNS, exercice 72 h |
| E5 | Configuration dangereuse non déployable, modification manuelle repérée | Contrôles Checkov, Rego et barrière sur le plan exact, puis Config, CloudTrail et plan quotidien | [Preuves Checkov et Conftest](../../.github/workflows/proofs.yml), essai TLS du 8 décembre |
| E6 | Attaque détectée et une personne prévenue | Événement applicatif sur refus entre agents, alarmes CloudWatch, EventBridge, topic SNS chiffré | Alarme `portelune-cross-agent-read`, tests du coffre |

> L’énoncé numérote six objectifs (E1 à E6). Les six sont traités ici.

## E1 · Personne ne peut, seul, faire arriver du code en production

**Ce qui le garantit**

1. **Une PR et une revue indépendante pour toucher `main`.** `scripts/configure-github.sh enforce|transition` pose la protection de la branche : check obligatoire `Portelune CI`, une approbation, approbation sur le dernier push, résolution des conversations, `enforce_admins`, aucune dérogation (`bypass_pull_request_allowances` vide), poussée directe limitée aux salariés désignés, force-push et suppression interdits.
2. **Une seconde validation avant la production.** L’environnement GitHub `production` exige un reviewer, interdit l’auto-validation (`prevent_self_review`), interdit le contournement par un administrateur (`can_admins_bypass: false`) et n’accepte que la branche `main`. Le job `deploy` de [release.yml](../../.github/workflows/release.yml) y est rattaché.
3. **Le développeur de l’ESN n’a aucun accès à la production.** Il contribue par fork avec le droit de lecture. Le rôle AWS de déploiement ne peut être pris que depuis l’environnement `production` (sujet OIDC exact, voir E2). Les workflows de livraison ne se déclenchent que sur `main`.
4. **Les workflows eux-mêmes sont verrouillés** par des règles Rego : `pull_request_target` interdit, `id-token: write` seulement dans un job avec `environment`, jamais au niveau du workflow, actions épinglées par SHA, `persist-credentials: false`.

![Parcours d’un changement, de la PR au déploiement](project-CICD.png)

**Comment on le prouve**

- La CI de PR s’exécute sur chaque PR vers `main` et son résultat est un check requis.
- Une PR sans revue reste bloquée : [PR #1](https://github.com/efrei-st2dso/st2dso-2026-projet-groupe-1/pull/1).
- Après fusion, le run de livraison attend l’approbation de l’environnement `production` : le blocage est visible dans l’onglet Actions.
- Les règles Rego des workflows sont testées par `conftest verify` ([policy/github](../../policy/github)).

Captures de la PR #4 avant approbation :

![État de fusion de la PR #4 : revue requise, fusion bloquée tant qu’une autre personne que le dernier auteur de push n’a pas approuvé](e1-revue-obligatoire.png)

*Le panneau d’état de fusion exige au moins une revue approuvante d’une personne ayant le droit d’écriture, et une approbation d’une personne autre que celle qui a poussé en dernier.*

![Fenêtre de revue : l’option Approve est grisée, « Pull request authors can't approve their own pull requests »](e1-auto-approbation-refusee.png)

*L’auteur de la PR ne peut pas l’approuver lui-même : l’option est désactivée.*

**Accepté.** Les droits d’administration de l’organisation appartiennent à un compte distinct. Les réglages GitHub sont posés par script, pas par Terraform : leur état se relit avec `gh api repos/<repo>/branches/main/protection` et `gh api repos/<repo>/environments/production`.

## E2 · Aucun secret de production dans le dépôt ni connu d’un développeur

**Ce qui le garantit**

1. **Pas de clé AWS dans GitHub.** La CI obtient des identifiants temporaires par OIDC. [bootstrap-aws.sh](../../scripts/bootstrap-aws.sh) crée trois rôles (`portelune-ci-publish`, `-deploy`, `-audit`). Chacun n’accepte que l’audience `sts.amazonaws.com` et le sujet exact de son environnement GitHub (`publication`, `production`, `audit`).
2. **Droits séparés par rôle** dans [ci-iam.tf](../../infra/platform/ci-iam.tf) : publication (ECR et SBOM), audit (lecture seule), déploiement (apply, étiquetage des tâches). `iam:PassRole` est borné aux rôles prévus et au service destinataire.
3. **La clé de session n’est jamais dans le code ni dans l’état Terraform.** L’administrateur la génère en CLI directement dans Secrets Manager. Elle est chiffrée par une clé KMS du projet. Le state ne contient que son ARN.
4. **Un seul rôle peut la lire.** Une politique de ressource refuse `GetSecretValue` à toute identité autre que le rôle d’exécution ECS ([runtime-iam.tf](../../infra/platform/runtime-iam.tf)). Le développeur n’en reçoit jamais la valeur.
5. **Garde-fous statiques** (Rego) : pas d’utilisateur IAM ni de clé d’accès longue durée, pas de politique IAM générique, secret Secrets Manager chiffré par une clé gérée, motif de secret potentiel refusé dans le Dockerfile.

**Comment on le prouve**

- Le workflow **Preuves Portelune**, job `oidc-denial`, tente de prendre le rôle de déploiement depuis l’environnement `oidc-verification`. Le test n’est réussi que si STS répond `AccessDenied` ([oidc-denial.sh](../../.github/ci/oidc-denial.sh)).
- Dans CloudTrail, `AssumeRoleWithWebIdentity` porte le run ID dans le nom de session (`publication-<run>-<tentative>`, `production-…`, `audit-…`).
- Aucun fichier du dépôt ne contient de clé : les variables GitHub ne portent que des identifiants non secrets (compte, bucket, ARN).

**Accepté.** L’administrateur AWS peut modifier les rôles. Le rôle d’exécution reçoit le secret : sans cela l’application ne pourrait pas signer les sessions.

## E3 · Savoir quel code, quelles dépendances et quel pipeline ont produit la version en production

Quatre questions, quatre réponses, toutes reliées à la tâche ECS qui tourne.

| Question | Réponse | Où la lire |
|---|---|---|
| Quel code ? | Le SHA du commit, `GitCommit` | Étiquette de la tâche et `git_sha` du manifeste |
| Quelles dépendances ? | Le SBOM CycloneDX de l’image, `SBOMArn` | S3 : `production/sboms/sha256-<digest>.cdx.json` |
| Quel pipeline ? | L’URL du run avec sa tentative, `PipelineRun` | Étiquette de la tâche et `run_url` du manifeste |
| Quelle image exacte ? | Le digest ECR, `ImageDigest` | Étiquette de la tâche et `image_digest` du manifeste |

**Ce qui le garantit**

1. **Une seule construction par run.** L’image est construite une fois, scannée, puis poussée avec un tag immuable `<sha>-<run>-<tentative>`. [publish.sh](../../.github/ci/publish.sh) en lit le digest ECR et vérifie que l’image publiée est bien celle qui a été construite et scannée (digest de configuration égal à l’identifiant local).
2. **Le SBOM est lié au digest.** Il est envoyé dans S3 sous une clé dérivée du digest, avec son SHA-256 en métadonnée. Le manifeste (`manifest.json`) relie commit, digest, SBOM et run.
3. **Le déploiement revérifie tout.** [deploy.sh](../../.github/ci/deploy.sh) refuse de continuer si le manifeste ne correspond pas au commit courant, au digest attendu ou au hash du SBOM, si `main` a avancé, ou si l’image ne correspond pas.
4. **Les tâches portent la preuve.** [verify-ecs.sh](../../.github/ci/verify-ecs.sh) attend un état stable, contrôle que chaque conteneur exécute le digest attendu et que `/health` répond, puis pose quatre étiquettes sur chaque tâche : `ImageDigest`, `SBOMArn`, `GitCommit`, `PipelineRun`. Il relit ensuite les étiquettes et échoue si l’une manque. Le rôle de déploiement ne peut poser que ces quatre clés, avec un format imposé ([ci-iam.tf](../../infra/platform/ci-iam.tf)).
5. **Le dossier de preuve est conservé.** `release.json` (manifeste, entrées Terraform, preuve ECS) est écrit dans le bucket de state versionné. Les artefacts du run sont gardés 90 jours.

**Retrouver l’origine d’un conteneur**

```bash
# 1. Étiquettes d’une tâche (taskArn visible dans la console ECS ou via list-tasks)
aws ecs list-tags-for-resource --resource-arn <taskArn>
#    → ImageDigest, SBOMArn, GitCommit, PipelineRun

# 2. Pipeline : ouvrir l’URL PipelineRun (workflow, auteur, journaux, approbation de production)
# 3. Dépendances : télécharger l’objet S3 désigné par SBOMArn et comparer son SHA-256 au manifeste
# 4. Code : git show <GitCommit>
```

![Console ECS : étiquettes GitCommit, ImageDigest, PipelineRun et SBOMArn de la tâche en production](e3-etiquettes-tache-ecs.png)

*Étiquettes de la tâche `ee67a279…` dans la console ECS, le 9 décembre 2026.*

**Comment on le prouve.** La vérification est faite par le pipeline lui-même à chaque livraison : sans les quatre étiquettes exactes sur chaque tâche, `verify-ecs.sh` échoue et le déploiement n’est pas enregistré. Le rapport `ecs.json` du run les contient.

**Accepté.** Les tâches lancées avant l’introduction d’une étiquette ne l’ont pas avant le déploiement suivant. Une tâche remplacée par ECS entre deux livraisons (arrêt, mise à l’échelle) démarre sans étiquettes tant que la propagation depuis le service n’est pas configurée. Les artefacts GitHub expirent après 90 jours : le dossier S3 est la référence longue.

## E4 · CVE critique corrigée en moins de 72 h, week-end compris

**Ce qui le garantit**

1. **Détecter avant la production.** Trivy bloque la PR si `uv.lock` contient une CVE critique, et bloque la livraison si l’image construite en contient une (paquets Python **et** système). Un scanner indisponible ou qui n’a rien lu bloque aussi : des gardes vérifient que le rapport contient bien des paquets.
2. **Détecter après la production.** Amazon Inspector scanne l’image ECR en continu. Une règle EventBridge envoie tout finding `CRITICAL` actif vers le topic SNS `portelune-alerts`, lu par le titulaire et le suppléant.
3. **Proposer le correctif.** Dependabot ouvre chaque lundi les mises à jour des actions, de `uv.lock`, des images de base et des providers Terraform (7 jours de maturation pour limiter les paquets compromis publiés puis retirés). Ses PR passent la même CI.
4. **Corriger vite.** Le chemin PR → fusion → approbation de production → déploiement est entièrement automatisé : le délai est celui de la revue et de l’approbation, pas du travail manuel. Deux personnes (titulaire et suppléant) assurent la couverture du week-end.

**Comment on le prouve**

- Le workflow **Preuves Portelune**, job `vulnerability`, analyse le verrou volontairement vulnérable de [fixtures/critical](../../fixtures/critical) et exige un refus avec au moins une CVE critique (par exemple CVE-2020-7471 sur Django).
- L’image Debian 12 a été refusée (CVE-2025-7458, CVE-2023-45853) puis remplacée par Debian 13, analysée sans CVE critique ([Dockerfile](../../Dockerfile)).
- L’exercice SNS du 8 décembre prouve l’émission de l’alerte ; la procédure 72 h est décrite dans [chaine.md](chaine.md#exercice-de-réponse-en-72-h).
- Le délai se mesure de l’heure de publication de la CVE à `verified_at` dans la preuve ECS du digest corrigé.

**Accepté.** Une panne de la base Trivy retarde la livraison. Un correctif qui n’existe pas encore chez l’éditeur ne peut pas être appliqué : on retire ou remplace alors la dépendance, ou on escalade et on documente la réduction du risque.

## E5 · Configuration dangereuse non déployable, modification manuelle repérée

**Ce qui le garantit**

1. **Avant la fusion** (PR) : Checkov bloque quatre contrôles S3 (CKV_AWS_53 à 56), Conftest applique les règles Rego sur le Dockerfile, les workflows et le Terraform (chiffrement, rétention, MFA, IAM génériques, ECR mutable, accès Internet entrant…), `terraform fmt` et `validate` vérifient le code.
2. **Avant l’apply** (production) : [check-plan.py](../../scripts/check-plan.py) lit le JSON du **plan exact** qui va être appliqué (le même fichier binaire sert à `show` et à `apply`) et refuse : bucket public, ACL actives, chiffrement absent, HTTP autorisé, destruction forcée, suppression ou remplacement du bucket.
3. **Après le déploiement** : AWS Config enregistre les ressources et évalue cinq règles S3 sur les ressources étiquetées `Project=Portelune`. Security Hub (bonnes pratiques de base) remonte les écarts. EventBridge route les non-conformités vers SNS. CloudTrail attribue chaque modification à une identité.
4. **Dérive** : [drift.yml](../../.github/workflows/drift.yml) rejoue chaque jour un plan en lecture seule depuis la révision déployée. Une dérive fait échouer le run, liste les ressources touchées et envoie un message Slack. L’accès Slack (webhook ou jeton de bot) est un secret de la CI, conservé dans AWS Secrets Manager (`portelune/ci/slack`) et lisible seulement par les rôles d’audit et de déploiement. Un échec de livraison est annoncé de la même façon.

**Comment on le prouve**

- Fixture [unsafe.tf](../../fixtures/checkov/unsafe/unsafe.tf) : le workflow **Preuves Portelune** exige que Checkov (CKV_AWS_54) **et** Conftest la refusent.
- [tests/test_plan.py](../../tests/test_plan.py) vérifie la barrière du plan : plan sain accepté, protection retirée ou inconnue refusée, chiffrement absent et octroi public refusés, remplacement du bucket refusé.
- Les règles Rego ont leurs propres tests (`conftest verify`, dossiers [policy](../../policy)).
- Essai réel du 8 décembre : politique TLS retirée d’un bucket de test, Config passe `NON_COMPLIANT` en 2 min 13 s, CloudTrail désigne l’identité CLI, TLS rétabli puis `COMPLIANT`.

**Accepté.** Les contrôles CSPM ont un délai de remontée et la dérive Terraform est sondée une fois par jour. Le socle (`infra/platform`) est administré à part et n’est pas dans le plan de production.

## E6 · Une attaque sur le service est détectée et une personne est prévenue

**Ce qui le garantit**

1. **Détection métier.** Quand un agent connecté tente de lire un dossier qui n’est pas le sien, l’application répond 404 (elle ne confirme pas l’existence du dossier) et journalise l’événement `case_access_denied` avec l’opération et l’identifiant de requête ([app.py](../../portelune/app.py)).
2. **Alarme.** Un filtre de métrique compte ces événements ; l’alarme `portelune-cross-agent-read` se déclenche dès la première occurrence dans la minute ([monitoring.tf](../../infra/platform/monitoring.tf)).
3. **Notification.** L’alarme publie dans le topic SNS `portelune-alerts`, chiffré par KMS, auquel sont abonnés le titulaire et le suppléant.
4. **Autres signaux vers le même topic** : échec de la purge (`portelune-purge-failed`), file de lettres mortes du Scheduler, CVE critique (Inspector), non-conformité Config et Security Hub.
5. **Réduction de la surface.** Lien de dépôt à jeton 256 bits stocké sous forme de hash, expiration à sept jours, 5 Mo et dix fichiers par dossier, MFA obligatoire, comptes créés par l’administrateur, session de quinze minutes.

**Comment on le prouve**

- [tests/test_coffre.py](../../tests/test_coffre.py) couvre le refus entre agents et l’événement journalisé, le lien expiré, la décision immuable et la reprise de purge.
- Exercice : deux sessions d’agent, relever le `X-Request-ID` du refus, retrouver l’événement dans le groupe `/portelune/app`, puis l’horodatage SNS confirmé par les deux destinataires (procédure dans [exploitation.md](exploitation.md)).

![Console CloudWatch : l’alarme portelune-cross-agent-read en état ALARM après des lectures refusées](AlarmCrossRead.png)

![Courriel AWS Notifications reçu à 20 h 46 min 50 s UTC : passage de l’alarme de OK à ALARM](MailCrossRead.png)

Exercice du 9 décembre 2026 sur le service en production : une lecture refusée entre agents fait passer l’alarme à `ALARM`, et le courriel part moins de deux minutes plus tard ([détail dans preuves.md](preuves.md#e6--une-attaque-sur-le-service-est-détectée-et-une-personne-est-prévenue)).

**Accepté.** Les occurrences rapprochées sont regroupées pendant l’état `ALARM`. Un agent désactivé dans Cognito garde sa session locale au plus quinze minutes. L’abonnement des destinataires et leur réception se relèvent après observation.
