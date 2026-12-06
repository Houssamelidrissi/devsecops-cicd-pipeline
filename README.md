# Chaîne CI/CD sécurisée (DevSecOps) — PFA EMSI 2026-2027

**Auteurs :** Youssef El Hanafi, Houssam El Idrissi  
**Encadrant :** Hatim Jaadouni

## Architecture actuelle (Socle Phases 1 & 2)

```text
.
├── .github/
│   ├── workflows/ci.yml      # Pipeline CI initial durci (GitHub Actions)
│   └── dependabot.yml        # Mises à jour automatisées (Actions + pip)
├── app/
│   └── __init__.py           # Application Flask + SQLAlchemy (/health, /api/items)
├── tests/
│   └── test_app.py           # Tests unitaires et API (pytest)
├── docs/
│   └── github-actions-setup.md
├── Dockerfile                # Image slim non-root avec HEALTHCHECK
├── docker-compose.yml        # Stack locale Flask + PostgreSQL 16
├── requirements.txt
├── requirements-dev.txt
└── wsgi.py
```

## Démarrage rapide en local

```powershell
python -m venv .venv
.\.venv\Scripts\Activate.ps1
pip install -r requirements-dev.txt
ruff check .
pytest -v
```

Avec Docker Compose :

```powershell
Copy-Item .env.example .env
docker compose up --build
```

## Feuille de route (Cahier des charges)

- [x] **Phase 1 (Socle)** : Application Flask + PostgreSQL conteneurisée et testée
- [x] **Phase 2** : Pipeline CI/CD initial GitHub Actions (permissions minimales, actions épinglées par SHA)
- [ ] **Phase 3** : Secrets (Gitleaks), SAST (Semgrep CE), SCA (Trivy)
- [ ] **Phase 4** : Scan d'image Docker (Trivy)
- [ ] **Phase 5** : Analyse IaC (Checkov + Trivy config)
- [ ] **Phase 6** : Tests DAST en staging (OWASP ZAP)
- [ ] **Phase 7** : Quality Gates bloquants et gestion des exceptions
- [ ] **Phase 8** : SBOM (Syft), signature keyless (Cosign) et publication GHCR
- [ ] **Phase 9** : Tableau de bord centralisé (DefectDojo) et métriques
- [ ] **Phase 10** : Tests comparatifs avant/après DevSecOps et documentation finale
