# Coffre Portelune

Prototype ST2DSO · FastAPI, Cognito, DynamoDB, S3 et ECS Express en eu-west-3. Utiliser uniquement des pièces fictives.

## Documentation

- [Énoncé](enonces/Projet%20-%20Cha%C3%AEne%20DevSecOps.pdf)
- [Objectifs E1 à E6](docs/projet/objectifs.md) · comment chaque objectif est tenu et prouvé
- [Preuves](docs/projet/preuves.md) · tests rejouables et résultats observés pour chaque objectif
- [Menaces](docs/projet/menaces.md) · [Chaîne et contrôles](docs/projet/chaine.md) · [Décisions](docs/projet/decisions.md)
- [Exploitation et préparation de la démonstration](docs/projet/exploitation.md)
- [Support de soutenance](docs/projet/support-soutenance.pdf) · [Vidéo de secours](docs/projet/demo-secours.mp4)

## Structure du dépôt

```text
.
├── portelune/               Application FastAPI
│   ├── app.py               Routes, contrôle d’accès par agent, événements de sécurité
│   ├── auth.py              Connexion Cognito (OIDC) et session
│   ├── storage.py           Accès DynamoDB et S3
│   ├── purge.py             Tâche de suppression des pièces échues
│   └── static/              Interface web (HTML, JS, CSS)
├── tests/                   Tests du coffre et de la barrière de plan Terraform
├── Dockerfile               Image de production (multi-étapes, utilisateur non root)
├── pyproject.toml, uv.lock  Dépendances Python verrouillées
│
├── infra/
│   ├── platform/            Socle géré par l’administrateur : ECR, réseau, cluster, IAM des
│   │                        tâches et de la CI, audit (CloudTrail, Config), alertes (SNS, CloudWatch)
│   └── production/          Pile déployée par la CI : service ECS, tâche de purge, S3, DynamoDB, Cognito
│
├── .github/
│   ├── workflows/           ci.yml (PR) · release.yml (publication et déploiement)
│   │                        drift.yml (dérive quotidienne) · proofs.yml (preuves de refus)
│   ├── ci/                  Scripts appelés par les workflows : scan, publication, déploiement,
│   │                        vérification ECS, installation des outils, preuve OIDC
│   └── dependabot.yml       Mises à jour automatiques hebdomadaires
├── policy/                  Politiques Rego (Conftest) : docker/, github/, terraform/, avec leurs tests
├── fixtures/                Entrées volontairement dangereuses, jamais installées ni appliquées
│   ├── checkov/unsafe/      Terraform S3 non sûr, refusé par Checkov et Conftest
│   └── critical/            Verrou uv avec une CVE critique, refusé par Trivy
├── scripts/                 Opérations administratives hors CI
│   ├── bootstrap-aws.sh     Fournisseur OIDC, bucket de state, trois rôles CI
│   ├── configure-github.sh  Environnements, protection de main, reviewers de production
│   └── check-plan.py        Barrière bloquante sur le plan Terraform exact
│
├── docs/projet/             Documentation du projet (voir ci-dessus), schémas et captures de preuve
└── enonces/                 Énoncé du projet
```

### Qui fait quoi

| Je veux… | Je regarde… |
|---|---|
| Comprendre ce qui est vérifié à chaque étape | [chaine.md](docs/projet/chaine.md) |
| Savoir comment un objectif est tenu | [objectifs.md](docs/projet/objectifs.md) |
| Retrouver l’origine d’un conteneur en production | [objectifs.md, E3](docs/projet/objectifs.md#e3--savoir-quel-code-quelles-dépendances-et-quel-pipeline-ont-produit-la-version-en-production) |
| Modifier l’application | `portelune/` et `tests/` |
| Modifier l’infrastructure | `infra/production/` (déployée par la CI) ou `infra/platform/` (administrateur) |
| Ajouter une règle de sécurité | `policy/` (avec son test `_test.rego`), puis une fixture si besoin |

## Vérifier une contribution

```bash
uv sync --locked
uv run --locked ruff check portelune scripts tests
uv run --locked pytest -q
terraform fmt -check -recursive infra
```

Les tests du coffre utilisent deux identités simulées et un stockage de test. L’environnement complet est construit par GitHub Actions après la fusion d’une PR et l’approbation de production.

## Dépôt de pièces

L’agent invité se connecte via Cognito, crée un dossier et copie le lien de dépôt. Le candidat peut déposer jusqu’à dix PDF de 5 Mo chacun pendant sept jours. Seul l’agent créateur peut télécharger les pièces et décider. Après décision, le dépôt est fermé. Le téléchargement est désactivé à l’échéance de J+30, puis le passage de purge supprime les objets.
