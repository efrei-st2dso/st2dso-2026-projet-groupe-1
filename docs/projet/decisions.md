# Décisions

[Commit d’implémentation](https://github.com/efrei-st2dso/st2dso-2026-projet-groupe-1/commit/f9423ee65d423b04fbb8870b18119d7a02a01a8f) · [PR #1](https://github.com/efrei-st2dso/st2dso-2026-projet-groupe-1/pull/1)

## 1. Ce qui bloque la mise en production · E1 et E4

- **Contexte.** L’équipe livre plusieurs fois par semaine, avec un prestataire qui contribue au code. Une CVE critique doit être corrigée en 72 h, week-end compris.
- **Options étudiées.** Revue seule, approbation de production seule, protections combinées. Scan informatif, blocage à HIGH, blocage à CRITICAL.
- **Choix.** GitHub Actions sur le dépôt public, PR revue par une personne indépendante et CI obligatoire, puis approbation production sans auto-validation. L’ESN contribue par fork. Trivy refuse une CVE critique ou une erreur du scanner. Inspector alerte après livraison.
- **Options écartées.** Une seule validation couvre une seule transition de confiance. Le scan informatif laisse arriver une CVE critique. Un seuil HIGH mobiliserait le même circuit sur des cas de sévérité plus faible.
- **Risque accepté.** Une panne de la base Trivy retarde la livraison. Le titulaire coordonne avec le suppléant, y compris le week-end, pour restaurer le scanner ou remplacer la dépendance dans le circuit normal.
- **Trace.** [Checks de PR](../../.github/workflows/ci.yml) · [Publication et approbation](../../.github/workflows/release.yml) · [Configuration GitHub](../../scripts/configure-github.sh).

## 2. Accès du pipeline et secrets · E2

- **Contexte.** Un jeton long terme dans un runner ou un fork augmenterait la portée d’une compromission.
- **Options étudiées.** Clés AWS par environnement, rôle OIDC commun, rôles OIDC séparés. Valeur de secret Terraform ou génération CLI.
- **Choix.** Trois rôles STS associés à publication, production et audit. Audience sts.amazonaws.com et sub immuable attendu par StringEquals. La clé de session est générée par l’administrateur en CLI, chiffrée par KMS et injectée par ECS. Le state ne contient que son ARN. Le déploiement transmet les rôles ECS prévus à leurs services destinataires.
- **Options écartées.** Une clé AWS longue durée doit être distribuée et tournée. Un rôle commun fusionne les permissions de lecture, de publication et de déploiement. Une version Secrets Manager créée par Terraform ferait transiter la valeur dans son état.
- **Risque accepté.** L’administrateur AWS peut modifier les protections IAM. Le rôle d’exécution doit recevoir le secret pour que l’application puisse signer les sessions.
- **Trace.** [Amorçage CLI](../../scripts/bootstrap-aws.sh) · [Politiques CI](../../infra/platform/ci-iam.tf) · [Accès au secret](../../infra/platform/runtime-iam.tf) · [Refus OIDC](../../.github/workflows/proofs.yml).

## 3. Preuve de ce qui tourne · E3

- **Contexte.** Une référence par tag ne permet pas de confirmer à elle seule ce que chaque tâche exécute.
- **Options étudiées.** Tag de version, digest lu dans la définition ECS, digest lu dans les tâches.
- **Choix.** Une image AMD64 simple par exécution, une analyse et un SBOM CycloneDX sur l’image construite, puis publication avec tag immuable. Le SBOM est stocké dans S3 sous une clé dérivée du digest; le manifeste relie commit, digest, ARN/hash du SBOM et run. La réussite est enregistrée après stabilisation, contrôle HTTPS et vérification des tags `ImageDigest`, `SBOMArn`, `GitCommit` et `PipelineRun` sur chaque tâche : de la tâche, on remonte à l’image, au SBOM, au commit et au run qui l’a livrée.
- **Options écartées.** Le tag seul peut désigner autre chose. La définition de tâche prouve la consigne au déploiement alors que des tâches précédentes peuvent encore servir.
- **Risque accepté.** Le manifeste public GitHub est disponible pendant la rétention des artefacts. La dernière preuve réussie est également stockée dans S3 versionné. À archiver avec le SBOM pour une conservation plus longue.
- **Trace.** [Publication du manifeste](../../.github/ci/publish.sh) · [Vérification ECS](../../.github/ci/verify-ecs.sh).

## 4. Barrière S3 et surveillance de la dérive · E5

- **Contexte.** Le bucket documentaire concentre l’actif le plus sensible. Une modification manuelle est possible malgré le pipeline.
- **Options étudiées.** Scan HCL, contrôle du plan Terraform final, prévention S3 au niveau du compte, détection Config seule ou combinée avec un plan quotidien.
- **Choix.** Le même fichier binaire sert à produire le JSON scanné et à exécuter apply. La politique impose blocage public, ACL désactivées, SSE-S3 et refus du HTTP. Config et CSPM observent les écarts de sécurité, CloudTrail attribue les changements, le plan CI quotidien compare la révision déployée aux ressources Terraform de production.
- **Options écartées.** Un scan HCL peut manquer la valeur résolue du plan. Une règle de compte s’étendrait aux autres projets AWS. Config ne couvre pas toute la configuration déclarée.
- **Risque accepté.** Les contrôles CSPM ont un délai de remontée et la dérive Terraform est sondée chaque jour. L’état administratif du socle est géré par l’administrateur dans une pile distincte.
- **Trace.** [Politique de plan](../../scripts/check-plan.py) · [Audit quotidien](../../.github/workflows/drift.yml) · [Config et CloudTrail](../../infra/platform/audit.tf).

## 5. Détection d’un refus entre agents · E6

- **Contexte.** Après connexion, un agent peut tenter d’utiliser un identifiant de dossier qui appartient à un collègue.
- **Options étudiées.** Surveillance des 403 HTTP, règles WAF, événement émis au moment du contrôle métier.
- **Choix.** Lorsqu’un agent tente une lecture qui ne correspond pas à son sub, l’application renvoie 404, journalise l’opération, l’heure et l’identifiant de requête. CloudWatch détecte le premier événement dans la fenêtre d’une minute et SNS avertit le titulaire et le suppléant.
- **Options écartées.** Un compteur HTTP ne distingue pas un dossier inconnu d’un refus entre agents. Le WAF ne connaît pas la propriété d’un dossier.
- **Risque accepté.** Les occurrences rapprochées sont regroupées pendant l’état ALARM. La désactivation d’un agent Cognito prend effet au plus tard à l’expiration de sa session locale de quinze minutes.
- **Trace.** [Autorisation et événement](../../portelune/app.py) · [Alarme et notification](../../infra/platform/monitoring.tf) · [Test inter-agents](../../tests/test_coffre.py).
