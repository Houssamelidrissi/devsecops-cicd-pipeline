# Politique de sécurité du pipeline & gestion des vulnérabilités

## 1. Seuils Quality Gates (`security/policy.yml`)

| Contrôle | Outil retenu | Sévérité bloquante (mode `blocking`) | Justification |
|---|---|---|---|
| **Secrets** | Gitleaks | Tout secret détecté (`max_total: 0`) | Un secret exposé dans Git reste compromis dans l'historique. |
| **SAST** | Semgrep CE | `CRITICAL = 0`, `HIGH = 0` | Bloque injections SQL, XSS, commandes dangereuses avant merge. |
| **SCA** | Trivy FS | `CRITICAL = 0`, `HIGH = 0` | Évite l'introduction de CVE critiques (type Log4Shell) et vérifie les licences. |
| **Conteneur** | Trivy Image | `CRITICAL = 0`, `HIGH = 0` | Empêche la publication d'images vulnérables vers GHCR. |
| **IaC** | Checkov + Trivy Config | `CRITICAL = 0`, `HIGH = 0` | Prévient les mauvaises configurations Terraform, Kubernetes et Compose. |
| **DAST** | OWASP ZAP | `HIGH = 0`, `MEDIUM <= 10` | Vérifie les failles exploitables à l'exécution en staging. |

## 2. Mode `audit` vs `blocking`

Conformément aux bonnes pratiques DevSecOps :
1. **Démarrage (`mode: audit`)** : collecte les alertes et calibre les faux positifs sans bloquer les développeurs.
2. **Durcissement (`mode: blocking`)** : tout dépassement de seuil renvoie le code de sortie `1` dans `scripts/quality_gate.py`, bloquant la Pull Request et empêchant la signature / publication vers GHCR.

## 3. Gestion des faux positifs (`security/exceptions.yml`)

Chaque exception doit comporter :
- `id`, `tool`, `rule_id`
- `reason` (justification technique)
- `approved_by` (validateur)
- `expires_at` (`YYYY-MM-DD`) : **toute exception expirée provoque l'échec automatique du Quality Gate**.

## 4. Cycle de traitement d'une vulnérabilité

1. **Détection** (PR / push) et centralisation (GitHub Security SARIF + SonarQube via `sonar-project.properties` et `scripts/sonarqube_sync.py`).
2. **Qualification** (vérification exploitabilité, score CVSS / faux positif).
3. **Correction** (correctif code, mise à jour dépendance, patch IaC) ou exception temporaire bornée.
4. **Re-vérification automatique** par le pipeline avant clôture et signature Cosign.
