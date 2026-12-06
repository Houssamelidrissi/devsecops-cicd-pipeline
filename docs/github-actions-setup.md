# Configuration de GitHub Actions (Phase 2)

Ce document décrit les mesures appliquées dès le pipeline initial (`.github/workflows/ci.yml`), conformément à la section *Sécurisation de la chaîne* du cahier des charges.

## 1. Mesures de durcissement appliquées dans `ci.yml`

- **Moindre privilège (`permissions: {}`)** : aucune permission par défaut au niveau du workflow ; chaque job déclare uniquement `contents: read`.
- **Épinglage par empreinte SHA (`uses: owner/action@<sha>`)** : toutes les actions tierces sont épinglées sur un commit immuable (contre-mesure directe face aux compromissions de tags comme *tj-actions*, 2025).
- **Désactivation de la persistance du token Git (`persist-credentials: false`)** : évite qu'un step ultérieur réutilise le jeton `GITHUB_TOKEN` depuis `.git/config`.
- **Runners éphémères (`ubuntu-latest`)** et `timeout-minutes` bornés.
- **Dependabot (`.github/dependabot.yml`)** : maintient à jour les empreintes SHA des actions et les paquets Python via Pull Requests.

## 2. Configuration recommandée sur le dépôt GitHub

Une fois le dépôt créé et poussé sur GitHub (`Settings` du dépôt) :

1. **Protection de la branche `main`** (*Settings → Branches → Add branch ruleset* ou *Branch protection rule*) :
   - Cocher **Require a pull request before merging** (au moins 1 approbation).
   - Cocher **Require status checks to pass before merging** et sélectionner :
     - `Lint & Tests unitaires`
     - `Build et vérification de l'image Docker`
   - Cocher **Require branches to be up to date before merging**.
   - Cocher **Do not allow bypassing the above settings**.
2. **Sécurité des Actions** (*Settings → Actions → General*) :
   - **Workflow permissions** : sélectionner *Read repository contents and packages permissions* (lecture seule par défaut).
3. **Environnements** (*Settings → Environments*) :
   - Créer `staging` et `production` (avec *Required reviewers* sur `production` pour les phases ultérieures).
