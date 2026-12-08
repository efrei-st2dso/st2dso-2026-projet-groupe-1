# Menaces

## Périmètre

Portelune remplace les pièces jointes envoyées par e-mail par un coffre de dossiers de location. Les agents invités créent un dossier, envoient un lien, consultent leurs pièces et enregistrent une décision. Les candidats déposent des PDF fictifs sans compte. Les pièces quittent le coffre à J+30 après la décision, avec un passage de purge toutes les quinze minutes.

**Actifs à protéger.** Pièces et métadonnées des dossiers, lien de dépôt et session agent, identité de livraison, image ECR, état Terraform, preuve du digest et capacité d’alerte.

**Frontières de confiance.** Navigateur ↔ Express HTTPS, session Cognito ↔ application, application ↔ stockage AWS, fork/PR ↔ main, GitHub Actions ↔ STS et contrôle AWS ↔ titulaires SNS.

**Priorisation.** Priorité 1 lorsque l’incident peut exposer plusieurs dossiers ou compromettre la production. Priorité 2 lorsque la portée est bornée à un dossier, une période ou une perte de preuve.

| Menace | Cible | Exigence | Priorité | Contrôle |
|---|---|---|---|---|
| Un compte de développement compromis livre une image qui copie les pièces | Dépôt, pipeline, ECS | E1 | 1 | Revue indépendante de la PR, droits de fusion réservés, approbation production par un autre utilisateur |
| Un contexte Actions non autorisé obtient des droits AWS ou lit la clé de session | STS, Secrets Manager | E2 | 1 | Trois rôles OIDC à audience et sujets exacts, accès au secret réservé au rôle d’exécution, PassRole borné |
| Un tag réutilisé fait démarrer une image différente de celle scannée | ECR, ECS | E3 | 1 | Tag immuable, digest ECR, hash de SBOM, vérification des tâches ECS stabilisées |
| Une CVE de l’image est publiée après la mise en service | Dépendances Python et système | E4 | 1 | Trivy CI, Inspector continu, alerte à deux personnes et procédure 72 h |
| Un changement de bucket autorise des lectures publiques ou HTTP | Terraform, S3 | E5 | 1 | Barrière sur le plan exact, Config/CSPM, CloudTrail et plan quotidien |
| Un agent connecté devine ou récupère le lien de téléchargement de l’autre agent | API, fichiers S3 | E6 | 1 | Contrôle sur le sub Cognito et l’agent assigné, réponse 404 et alarme CloudWatch |
| Un lien de dépôt fuit ou un candidat envoie des fichiers trop lourds | Dépôt public | E6 | 2 | Jeton de 256 bits stocké sous forme de hash, expiration sept jours, 5 Mo et dix fichiers par dossier |
| Une échéance de suppression est manquée après un échec S3 | S3, DynamoDB | E5 | 2 | Marquage de purge après suppression, relance toutes les quinze minutes et alarmes d’échec |
