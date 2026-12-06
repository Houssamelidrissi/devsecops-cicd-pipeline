# Chaîne CI/CD sécurisée (DevSecOps) — PFA CIR 2026-2027

Pipeline DevSecOps complet et modulaire (**GitHub Actions**) conçu pour analyser, tester, signer et déployer une **application déjà existante** (par défaut `bkimminich/juice-shop:latest` ou tout dépôt/image configuré via `TARGET_IMAGE` ou placé dans `target-app/`).

## Architecture de la chaîne

```text
Commit / PR
  ├── Pre-commit (.pre-commit-config.yaml) : Gitleaks, Hadolint, detect-private-key
  ├── Secrets       : Gitleaks (JSON + SARIF -> GitHub Security)
  ├── SAST          : Semgrep CE (multi-langages & OWASP Top 10)
  ├── SCA/Licences  : Trivy FS
  ├── IaC Security  : Checkov + Trivy Config + Hadolint (Terraform, K8s, Compose)
  ├── Conteneur     : Trivy Image + SBOM Syft (CycloneDX & SPDX)
  ├── Staging/DAST  : Docker Compose durci + OWASP ZAP Baseline
  ├── Quality Gate  : scripts/quality_gate.py (policy.yml + exceptions.yml + métriques)
  ├── Centralisation: SonarQube (scan + import SARIF + Quality Gate) + Prometheus/Grafana
  └── Livraison     : Push GHCR + Signature Keyless OIDC & Attestation SBOM (Cosign)
```

## Structure du dépôt

- [`.github/workflows/devsecops.yml`](.github/workflows/devsecops.yml) : pipeline CI/CD DevSecOps complet (actions épinglées par SHA, `permissions: {}` par défaut).
- [`.github/workflows/scorecard.yml`](.github/workflows/scorecard.yml) : audit hebdomadaire OpenSSF Scorecard de la chaîne elle-même.
- [`.github/CODEOWNERS`](.github/CODEOWNERS) & [`.github/dependabot.yml`](.github/dependabot.yml) : revue obligatoire et mises à jour automatisées.
- [`security/`](security/) : `policy.yml`, `exceptions.yml` (avec expiration), `.gitleaks.toml`.
- [`scripts/`](scripts/) : `quality_gate.py` (évaluateur + résumé GitHub + métriques) et `sonarqube_sync.py`.
- [`infra/`](infra/) : Terraform (`infra/terraform/`), Kubernetes durci (`infra/k8s/`), Docker Compose staging (`infra/staging/`), Policy-as-Code Kyverno & OPA (`infra/policies/`).
- [`monitoring/`](monitoring/) : stack locale SonarQube Community + Prometheus + Grafana.
- [`docs/`](docs/) : guides d'architecture, sécurité GitHub Actions et politique de vulnérabilités.

## Brancher votre application existante

1. **Par image existante** : définir la variable de dépôt GitHub `TARGET_IMAGE` (ex. `ghcr.io/mon-org/mon-app:1.0.0`) ou la saisir au lancement manuel (`workflow_dispatch`).
2. **Par code source + Dockerfile** : placer le code et le `Dockerfile` dans `target-app/` (ou à la racine). Le pipeline exécute automatiquement Gitleaks, Semgrep, Trivy FS, Hadolint, le build Docker, le scan image, le SBOM, le déploiement staging et ZAP.

## Tests locaux du Quality Gate

```powershell
python -m venv .venv
.\.venv\Scripts\Activate.ps1
pip install -r requirements-ci.txt
ruff check scripts tests
pytest -v
```
