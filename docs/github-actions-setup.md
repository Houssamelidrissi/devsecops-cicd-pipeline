# Configuration de GitHub Actions & Durcissement (Phase 5)

Ce document décrit les mesures de sécurité appliquées sur la chaîne elle-même (`.github/workflows/devsecops.yml` et `.github/workflows/scorecard.yml`).

## 1. Contrôles intégrés dans les workflows

- **Moindre privilège (`permissions: {}`)** : aucune permission accordée par défaut ; chaque job déclare strictement ce dont il a besoin (`contents: read`, `security-events: write`, `packages: write`, `id-token: write`).
- **Épinglage par empreinte SHA (`uses: owner/action@<sha>`)** : toutes les actions tierces sont verrouillées sur un commit immuable (protection contre la compromission de tags).
- **Désactivation de la persistance des identifiants (`persist-credentials: false`)** sur `actions/checkout`.
- **Signature OIDC sans clé statique (`cosign sign --yes`)** : aucun secret privé de signature stocké dans GitHub.
- **Audit automatisé OpenSSF Scorecard** (`scorecard.yml`) : vérifie chaque semaine l'état de durcissement du dépôt.
- **Dependabot (`.github/dependabot.yml`)** et **CODEOWNERS (`.github/CODEOWNERS`)**.

## 2. Paramétrage à activer sur GitHub (Settings)

1. **Protection de la branche `main`** (*Settings → Branches → Branch protection / Ruleset*) :
   - Exiger une Pull Request et l'approbation des `CODEOWNERS`.
   - Exiger la réussite des contrôles : `Tests unitaires Quality Gate & Lint`, `Secrets (Gitleaks)`, `SAST (Semgrep CE)`, `SCA & Licences (Trivy FS)`, `IaC Security (Checkov + Trivy)`, `Conteneur (Trivy) & SBOM (Syft)`, `Staging Compose + DAST (OWASP ZAP)`, `Quality Gate & Centralisation`.
   - Exiger des commits signés (*Require signed commits*) si activé pour l'équipe.
2. **Permissions Actions** (*Settings → Actions → General*) :
   - Sélectionner *Read repository contents and packages permissions* par défaut.
3. **Variables & Secrets optionnels** :
   - Variable `TARGET_IMAGE` : image de votre application existante (défaut : `bkimminich/juice-shop:latest`).
   - Variable `SONAR_HOST_URL` + Secret `SONAR_TOKEN` : pour activer l'analyse et l'import des rapports SARIF vers SonarQube.
