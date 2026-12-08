# Coffre Portelune

Prototype ST2DSO · FastAPI, Cognito, DynamoDB, S3 et ECS Express en eu-west-3. Utiliser uniquement des pièces fictives.

- [Énoncé](enonces/Projet%20-%20Cha%C3%AEne%20DevSecOps.pdf)
- [Menaces](docs/projet/menaces.md) · [Chaîne et preuves](docs/projet/chaine.md) · [Décisions](docs/projet/decisions.md)
- [Support de soutenance](docs/projet/support-soutenance.pdf) · [Vidéo de secours](docs/projet/demo-secours.mp4)
- [Exploitation et préparation de la démonstration](docs/projet/exploitation.md)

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
