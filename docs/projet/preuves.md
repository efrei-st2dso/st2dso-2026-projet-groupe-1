# Preuves que les objectifs fonctionnent

Cette page répond à une seule question : **pour chaque objectif, quel test le prouve, comment le rejouer, et qu’a-t-on observé ?** Les mécanismes sont décrits dans [objectifs.md](objectifs.md) et les contrôles dans [chaine.md](chaine.md).

Relevé effectué le **9 décembre 2026** sur le dépôt `efrei-st2dso/st2dso-2026-projet-groupe-1` et le compte AWS du projet (eu-west-3). Légende : **Prouvé** = observé et lié à une trace · **À relever** = le test existe mais n’a pas encore été exécuté ou observé.

| Objectif | Test principal | Statut |
|---|---|---|
| E1 | Revues et approbations de production par des personnes différentes | Prouvé |
| E2 | Refus OIDC hors production, absence de secret dans le dépôt | Prouvé |
| E3 | Étiquettes des tâches en production égales au dossier de livraison | Prouvé |
| E4 | Refus d’une CVE critique, alerte SNS | Refus prouvé · 72 h à relever |
| E5 | Refus d’une configuration dangereuse, dérive manuelle repérée | Refus prouvé · dérive quotidienne à relever |
| E6 | Refus entre agents journalisé | Alarme et courriel prouvés · réception par le suppléant à relever |

## Les workflows de test

| Workflow | Déclenchement | Ce qu’il prouve | Dernier run |
|---|---|---|---|
| [Pull request](../../.github/workflows/ci.yml) · `Portelune CI` | Chaque PR | Tests, politiques Rego, Checkov, Terraform et scan du verrou passent avant fusion | [Run 48368099599](https://github.com/efrei-st2dso/st2dso-2026-projet-groupe-1/actions/runs/48368099599), réussi |
| [Preuves Portelune](../../.github/workflows/proofs.yml) | Manuel sur `main` | Les contrôles **refusent** les entrées dangereuses : CVE critique, S3 non sûr, rôle de production depuis un mauvais contexte | [Run 48340696322](https://github.com/efrei-st2dso/st2dso-2026-projet-groupe-1/actions/runs/48340696322), 3 jobs réussis |
| [Livraison Portelune](../../.github/workflows/release.yml) | Fusion dans `main` | Chaîne complète jusqu’aux tâches ECS étiquetées | [Run 48368678960](https://github.com/efrei-st2dso/st2dso-2026-projet-groupe-1/actions/runs/48368678960), réussi |
| [Dérive Portelune](../../.github/workflows/drift.yml) | Chaque jour, ou manuel | Une modification hors pipeline apparaît dans le plan | [Run 48405547560](https://github.com/efrei-st2dso/st2dso-2026-projet-groupe-1/actions/runs/48405547560) : le workflow tourne et **échoue** en listant 3 ressources (voir E5) |

Un test de refus réussit quand le contrôle **échoue comme prévu**. C’est pourquoi `proofs.yml` vérifie le code de sortie et le contenu du rapport, pas seulement l’absence d’erreur.

## E1 · Personne ne peut, seul, faire arriver du code en production

**Test.** Une PR ne peut pas être fusionnée sans approbation d’un tiers, et un déploiement ne démarre pas sans approbation d’une personne qui ne l’a pas déclenché.

**Observé**

| Constat | Trace |
|---|---|
| `main` est protégée (`protected: true`) | `gh api repos/efrei-st2dso/st2dso-2026-projet-groupe-1/branches/main` |
| Des PR restent bloquées en attente de revue : les PR Dependabot #6 et #7 sont en `REVIEW_REQUIRED` | [PR #6](https://github.com/efrei-st2dso/st2dso-2026-projet-groupe-1/pull/6) · [PR #7](https://github.com/efrei-st2dso/st2dso-2026-projet-groupe-1/pull/7) |
| PR #9 : auteur `thmspi`, approuvée par `lefabslab`, fusionnée par `lefabslab` | [PR #9](https://github.com/efrei-st2dso/st2dso-2026-projet-groupe-1/pull/9) |
| PR #11 : auteur `thmspi`, approuvée par `lefabslab`, fusionnée par `thmspi` | [PR #11](https://github.com/efrei-st2dso/st2dso-2026-projet-groupe-1/pull/11) |
| Production du run 48363692887 (fusion par `lefabslab`) approuvée par `thmspi` | [Run](https://github.com/efrei-st2dso/st2dso-2026-projet-groupe-1/actions/runs/48363692887) |
| Production du run 48368678960 (fusion par `thmspi`) approuvée par `lefabslab` | [Run](https://github.com/efrei-st2dso/st2dso-2026-projet-groupe-1/actions/runs/48368678960) |
| Environnement `production` : reviewers `thmspi` et `lefabslab`, auto-validation interdite, contournement par un administrateur interdit, branche `main` seule | `gh api repos/efrei-st2dso/st2dso-2026-projet-groupe-1/environments/production` |

**Captures** (PR #4, avant approbation)

![Panneau d’état de fusion : revue requise et fusion bloquée](e1-revue-obligatoire.png)

*« Review required : at least 1 approving review is required by reviewers with write access » et « Merging is blocked : new changes require approval from someone other than the last pusher ». Le bouton de fusion est désactivé.*

![Fenêtre de revue : l’auteur ne peut pas approuver sa propre PR](e1-auto-approbation-refusee.png)

*« Pull request authors can’t approve their own pull requests ».*

**Rejouer**

```bash
gh api repos/efrei-st2dso/st2dso-2026-projet-groupe-1/branches/main --jq .protected
gh api repos/efrei-st2dso/st2dso-2026-projet-groupe-1/actions/runs/<run>/approvals --jq '.[] | .user.login'
```

Comparer l’approbateur à la personne qui a fusionné : ils doivent différer.

**À relever.** Les captures montrent la revue obligatoire, l’approbation par une autre personne que le dernier auteur de push et le refus de l’auto-approbation. Reste `enforce_admins` (les administrateurs sont soumis aux mêmes règles), lisible seulement par un administrateur : `gh api repos/.../branches/main/protection`.

## E2 · Aucun secret de production dans le dépôt ni connu d’un développeur

**Test.** Le contexte `oidc-verification` ne peut pas prendre le rôle de production, et aucun secret n’est présent dans le dépôt.

**Observé**

| Constat | Trace |
|---|---|
| Le rôle `portelune-ci-deploy` est refusé (`AccessDenied`) depuis `oidc-verification` | Job `Refus OIDC hors production` du [run 48340696322](https://github.com/efrei-st2dso/st2dso-2026-projet-groupe-1/actions/runs/48340696322), réussi |
| Les trois rôles CI utilisent des sessions nommées d’après le run (`publication-<run>`, `production-<run>`) | CloudTrail, événement `AssumeRoleWithWebIdentity` |
| Aucune clé AWS, clé privée ou valeur de clé de session dans le dépôt | Recherche ci-dessous : 0 résultat |
| Aucun utilisateur ni clé d’accès IAM dans Terraform | Recherche ci-dessous : 0 résultat |
| Les règles Rego refusent un utilisateur IAM, une clé d’accès ou un secret figé dans le Dockerfile | `conftest verify` et `bash .github/ci/policy.sh`, réussis |

**Rejouer**

```bash
git grep -nIE 'AKIA[0-9A-Z]{16}|aws_secret_access_key|-----BEGIN [A-Z ]*PRIVATE KEY' -- . ':!uv.lock' ':!policy' ':!docs'
git grep -nE 'resource "aws_iam_(user|access_key)"' -- infra
gh workflow run proofs.yml --ref main        # puis lire le job « Refus OIDC hors production »
```

## E3 · Savoir quel code, quelles dépendances et quel pipeline ont produit la version en production

**Test.** Depuis la tâche ECS qui tourne, retrouver le commit, le run, l’image et le SBOM, puis vérifier qu’ils concordent avec le dossier de livraison.

**Observé le 9 décembre 2026** sur la tâche `ee67a279…` :

| Source | Commit | Run | Digest |
|---|---|---|---|
| Étiquettes de la tâche ECS | `d84b105fe871c81fee9c19e025e5ae342bb3ff23` | `…/actions/runs/48368678960/attempts/1` | `sha256:5ebcffa3bb7bcb4a6a5b751319af29d1715256cbd40294ad286fdeb6a185c156` |
| `release.json` dans S3 | `d84b105fe871c81fee9c19e025e5ae342bb3ff23` | `…/actions/runs/48368678960` (tentative 1) | `sha256:5ebcffa3bb7bcb4a6a5b751319af29d1715256cbd40294ad286fdeb6a185c156` |
| Digest réellement exécuté par le conteneur | | | `sha256:5ebcffa3bb7bcb4a6a5b751319af29d1715256cbd40294ad286fdeb6a185c156` |

![Console ECS : étiquettes de la tâche en production](e3-etiquettes-tache-ecs.png)

*Les mêmes étiquettes dans la console ECS.*

Les trois colonnes concordent. L’étiquette `SBOMArn` désigne `production/sboms/sha256-5ebcffa3….cdx.json` dans le bucket de state, identique à `sbom.arn` du dossier. Le commit `d84b105` est le merge de la PR #11.

**Un échec instructif.** Le run [48363692887](https://github.com/efrei-st2dso/st2dso-2026-projet-groupe-1/actions/runs/48363692887), après la fusion de la PR #9, a échoué à l’étape d’étiquetage : `AccessDeniedException` sur `TagResource`. La politique IAM déployée n’autorisait pas encore `GitCommit` et `PipelineRun`. Après correction de la politique du rôle, le run suivant a réussi. Le pipeline échoue donc bien **fermé** : sans les quatre étiquettes, la livraison n’est pas enregistrée.

**Rejouer**

```bash
aws ecs list-tasks --cluster portelune --desired-status RUNNING --region eu-west-3
aws ecs list-tags-for-resource --region eu-west-3 --resource-arn <taskArn>
aws s3 cp s3://portelune-tfstate-044854093149-eu-west-3/production/release.json -
```

Comparer `GitCommit`, `PipelineRun` et `ImageDigest` à `git_sha`, `run_url` et `image_digest`.

## E4 · CVE critique corrigée en moins de 72 h, week-end compris

**Test.** Une dépendance critique est refusée avant la production. Une CVE publiée après coup déclenche une alerte reçue par deux personnes.

**Observé**

| Constat | Trace |
|---|---|
| Un verrou volontairement vulnérable est refusé par Trivy, avec au moins une CVE critique dans le rapport | Job `Refus du verrou de démonstration` du [run 48340696322](https://github.com/efrei-st2dso/st2dso-2026-projet-groupe-1/actions/runs/48340696322), réussi |
| Le verrou réel est analysé à chaque PR | Check `Portelune CI`, [run 48368099599](https://github.com/efrei-st2dso/st2dso-2026-projet-groupe-1/actions/runs/48368099599) |
| L’image Debian 12 a été refusée (CVE-2025-7458, CVE-2023-45853), puis remplacée | [Dockerfile](../../Dockerfile) |
| Dependabot a ouvert des PR de mise à jour qui passent la même CI | [PR #6](https://github.com/efrei-st2dso/st2dso-2026-projet-groupe-1/pull/6) · [PR #7](https://github.com/efrei-st2dso/st2dso-2026-projet-groupe-1/pull/7) · [PR #8](https://github.com/efrei-st2dso/st2dso-2026-projet-groupe-1/pull/8) |
| Une alerte d’exercice a été acceptée par SNS le 8 décembre à 13 h 32 min 43 UTC | Identifiant SNS `7be8790d-279d-551e-9c85-1a9f2ea1148b` |

**À relever.** Le délai de 72 h n’a pas été mesuré sur une vraie CVE. Procédure : noter l’heure UTC de publication de l’avis, puis l’heure `verified_at` de la preuve ECS du digest corrigé ([chaine.md](chaine.md#exercice-de-réponse-en-72-h)). La réception de l’alerte par le titulaire et le suppléant reste à confirmer auprès d’eux.

**Rejouer**

```bash
gh workflow run proofs.yml --ref main        # job « Refus du verrou de démonstration »
```

## E5 · Configuration dangereuse non déployable, modification manuelle repérée

**Test.** Une configuration S3 dangereuse est refusée par trois contrôles. Une modification manuelle déclenche une non-conformité attribuée à son auteur.

**Observé**

| Constat | Trace |
|---|---|
| Checkov refuse la fixture S3 sur `CKV_AWS_54`, et Conftest refuse la même ressource avec le message attendu | Job `Refus S3 dangereux par Checkov` du [run 48340696322](https://github.com/efrei-st2dso/st2dso-2026-projet-groupe-1/actions/runs/48340696322), réussi |
| La barrière du plan refuse un bucket sans protection, sans chiffrement, avec octroi public, ou remplacé | `uv run --locked pytest tests/test_plan.py`, réussi |
| Les politiques Rego passent leurs propres tests | `conftest verify` puis `conftest test` sur le Dockerfile, les workflows et le Terraform, réussis |
| Le plan accepté est enregistré à chaque livraison | `Plan accepté · bucket documentaire privé, chiffré, HTTPS et ACL désactivées` dans le run 48368678960 |
| Retrait de TLS d’un bucket de test le 8 décembre à 13 h 24 min 03 UTC : Config passe `NON_COMPLIANT` à 13 h 26 min 16 UTC (2 min 13 s), puis `COMPLIANT` après rétablissement. CloudTrail attribue la modification à l’identité CLI | [Événement CloudTrail](https://eu-west-3.console.aws.amazon.com/cloudtrail/home?region=eu-west-3#/events/b04ff28e-441f-4504-8e64-3d0b55764891) |

**Observé le 9 décembre.** Le workflow de dérive a tourné à la demande (run 48405547560, commit `cb7da4e`) et **échoue** : il détecte un écart et le liste dans le résumé du run, ce qui prouve que la détection fonctionne. Le détail montre que Terraform veut modifier le service ECS Express (groupe de sécurité attribué par ECS, absent de la configuration), ce qui rend inconnus le client Cognito et le paramètre SSM qui en dépendent. Rejoué avec des droits d’administrateur, le même plan ne montre **aucun changement** : l’alerte vient donc du plan du rôle d’audit, pas d’une modification manuelle. Cause en cours d’analyse.

![Run Dérive Portelune n° 5 en échec, lancé à la main sur main (commit cb7da4e)](e5-derive-run-echec.png)

**À relever.** Un run **sans dérive** une fois la cause corrigée, puis une dérive provoquée volontairement (par exemple une étiquette ajoutée à la main sur le bucket de test) qui fait échouer le run en listant la ressource.

**Rejouer**

```bash
uv run --locked pytest tests/test_plan.py
bash .github/ci/policy.sh                    # nécessite conftest
gh workflow run proofs.yml --ref main        # job « Refus S3 dangereux par Checkov »
gh workflow run drift.yml --ref main
```

## E6 · Une attaque sur le service est détectée et une personne est prévenue

**Test.** Un agent qui lit le dossier d’un autre reçoit un 404 et provoque un événement journalisé, qui déclenche l’alarme puis un message SNS.

**Observé**

| Constat | Trace |
|---|---|
| L’agent B reçoit un 404 sur la pièce de l’agent A, et exactement un événement `case_access_denied` est journalisé avec les champs `event`, `operation`, `time`, `request_id`. Le `request_id` égale l’en-tête `X-Request-ID` de la réponse | [test_coffre.py](../../tests/test_coffre.py), exécuté à chaque PR (10 tests réussis) |
| Une alerte d’exercice a atteint le topic SNS le 8 décembre | Identifiant SNS `7be8790d-279d-551e-9c85-1a9f2ea1148b` |
| Le 9 décembre, des lectures refusées sur le service en production font passer `portelune-cross-agent-read` de `OK` à `ALARM` : la métrique `CrossAgentReadDenied` vaut 4 à 20 h 45 UTC, pour un seuil de 1 par minute | Capture ci-dessous |
| Le topic SNS a envoyé le courriel `ALARM: "portelune-cross-agent-read"` à 20 h 46 min 50 s UTC, soit moins de deux minutes après la mesure | Capture ci-dessous |

![Console CloudWatch : l’alarme portelune-cross-agent-read est en alarme, la métrique CrossAgentReadDenied dépasse le seuil de 1](AlarmCrossRead.png)

*L’alarme en état `ALARM` dans la console CloudWatch.*

![Courriel AWS Notifications : ALARM portelune-cross-agent-read, OK vers ALARM, 4.0 supérieur ou égal au seuil 1.0, à 20 h 46 min 50 s UTC](MailCrossRead.png)

*Le courriel reçu : passage `OK -> ALARM`, « 1 datapoint [4.0 (09/12/26 20:45:00)] was greater than or equal to the threshold (1.0) ».*

**À relever.** La chaîne complète est observée, de la lecture refusée au courriel. Restent : le `X-Request-ID` d’une des lectures refusées rapproché de son événement dans `/portelune/app`, et la confirmation de réception par le suppléant (la capture ne montre qu’un destinataire).

**Limite connue.** Le filtre de métrique ne retient que `operation = "read"`. Une tentative de décision (`operation = "decision"`) sur le dossier d’un autre est journalisée mais ne déclenche pas l’alarme. À corriger en retirant cette condition du motif.

**Rejouer**

```bash
uv run --locked pytest tests/test_coffre.py -k agent_access
aws logs filter-log-events --log-group-name /portelune/app --filter-pattern '{ $.event = "case_access_denied" }' --region eu-west-3
aws cloudwatch describe-alarms --alarm-names portelune-cross-agent-read --region eu-west-3
```

## Ce qui reste à relever

| Objectif | Preuve manquante | Qui peut la produire |
|---|---|---|
| E1 | Valeur de `enforce_admins` sur `main` | Compte administrateur |
| E4 | Mesure du délai de 72 h et réception de l’alerte par deux personnes | Titulaire et suppléant |
| E5 | Premier run de dérive, puis dérive provoquée et repérée | Un salarié, après `gh workflow run drift.yml` |
| E6 | Réception du courriel par le suppléant, et `X-Request-ID` rapproché de l’événement journalisé | Suppléant, et un salarié avec deux comptes agent |
