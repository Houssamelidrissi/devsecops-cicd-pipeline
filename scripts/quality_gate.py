from __future__ import annotations

import argparse
import datetime as dt
import json
import os
import sys
from pathlib import Path
from typing import Any

import yaml

SEVERITIES = ("CRITICAL", "HIGH", "MEDIUM", "LOW", "INFO")


def load_yaml(path: Path) -> dict[str, Any]:
    """Load a YAML file safely, returning an empty dict if missing."""
    if not path.exists():
        return {}
    with path.open("r", encoding="utf-8") as handle:
        return yaml.safe_load(handle) or {}


def load_json(path: Path) -> Any:
    """Load a JSON file safely, returning None if missing or empty."""
    if not path.exists() or path.stat().st_size == 0:
        return None
    with path.open("r", encoding="utf-8") as handle:
        return json.load(handle)


def normalize_severity(raw: str | None) -> str:
    """Normalize tool-specific severity strings to standard levels."""
    if not raw:
        return "INFO"
    val = str(raw).strip().upper()
    mapping = {
        "ERROR": "HIGH",
        "WARNING": "MEDIUM",
        "WARN": "MEDIUM",
        "NOTE": "LOW",
        "UNKNOWN": "INFO",
        "3": "HIGH",
        "2": "MEDIUM",
        "1": "LOW",
        "0": "INFO",
    }
    if val in SEVERITIES:
        return val
    return mapping.get(val, "INFO")


def evaluate_exceptions(
    exceptions_cfg: dict[str, Any], today: dt.date
) -> tuple[dict[tuple[str, str], dict[str, Any]], list[dict[str, Any]]]:
    """Split exceptions into active lookup table and expired entries."""
    active: dict[tuple[str, str], dict[str, Any]] = {}
    expired: list[dict[str, Any]] = []

    for exc in exceptions_cfg.get("exceptions", []):
        exp_raw = str(exc.get("expires_at", ""))
        try:
            exp_date = dt.date.fromisoformat(exp_raw)
        except ValueError:
            expired.append({**exc, "error": "Invalid expires_at date"})
            continue

        if exp_date < today:
            expired.append(exc)
        else:
            key = (str(exc.get("tool", "")).lower(), str(exc.get("rule_id", "")))
            active[key] = exc

    return active, expired


def parse_gitleaks(data: Any) -> list[dict[str, str]]:
    if not isinstance(data, list):
        return []
    return [
        {"tool": "gitleaks", "rule_id": str(item.get("RuleID", "secret")), "severity": "CRITICAL"}
        for item in data
    ]


def parse_semgrep(data: Any) -> list[dict[str, str]]:
    if not isinstance(data, dict):
        return []
    findings = []
    for res in data.get("results", []):
        sev = res.get("extra", {}).get("severity", "MEDIUM")
        findings.append(
            {
                "tool": "semgrep",
                "rule_id": str(res.get("check_id", "semgrep-rule")),
                "severity": normalize_severity(sev),
            }
        )
    return findings


def parse_trivy(data: Any, tool_name: str) -> list[dict[str, str]]:
    if not isinstance(data, dict):
        return []
    findings = []
    for result in data.get("Results", []):
        for vuln in result.get("Vulnerabilities") or []:
            findings.append(
                {
                    "tool": tool_name,
                    "rule_id": str(vuln.get("VulnerabilityID", "CVE-UNKNOWN")),
                    "severity": normalize_severity(vuln.get("Severity")),
                }
            )
        for misconf in result.get("Misconfigurations") or []:
            findings.append(
                {
                    "tool": tool_name,
                    "rule_id": str(misconf.get("ID", "MISCONF")),
                    "severity": normalize_severity(misconf.get("Severity")),
                }
            )
    return findings


def parse_checkov(data: Any) -> list[dict[str, str]]:
    if not data:
        return []
    reports = data if isinstance(data, list) else [data]
    findings = []
    for report in reports:
        if not isinstance(report, dict):
            continue
        failed = report.get("results", {}).get("failed_checks", [])
        for chk in failed:
            sev = chk.get("severity") or "MEDIUM"
            findings.append(
                {
                    "tool": "checkov",
                    "rule_id": str(chk.get("check_id", "CKV_UNKNOWN")),
                    "severity": normalize_severity(sev),
                }
            )
    return findings


def parse_zap(data: Any) -> list[dict[str, str]]:
    if not isinstance(data, dict):
        return []
    findings = []
    for site in data.get("site", []):
        for alert in site.get("alerts", []):
            findings.append(
                {
                    "tool": "owasp-zap",
                    "rule_id": str(alert.get("pluginid", alert.get("alert", "ZAP"))),
                    "severity": normalize_severity(alert.get("riskcode")),
                }
            )
    return findings


def summarize_findings(
    findings: list[dict[str, str]],
    active_exceptions: dict[tuple[str, str], dict[str, Any]],
) -> tuple[dict[str, int], int]:
    """Count findings by severity after applying active exceptions."""
    counts = {sev: 0 for sev in SEVERITIES}
    suppressed = 0
    for item in findings:
        key = (item["tool"].lower(), item["rule_id"])
        if key in active_exceptions:
            suppressed += 1
            continue
        counts[item["severity"]] = counts.get(item["severity"], 0) + 1
    return counts, suppressed


def evaluate_stage(
    stage_name: str,
    rule: dict[str, Any],
    counts: dict[str, int],
) -> tuple[bool, list[str]]:
    """Evaluate a single stage against policy thresholds."""
    reasons: list[str] = []
    total = sum(counts.values())

    if "max_total" in rule and total > int(rule["max_total"]):
        reasons.append(f"total={total} > max_total={rule['max_total']}")
    for sev_key, field in (
        ("CRITICAL", "max_critical"),
        ("HIGH", "max_high"),
        ("MEDIUM", "max_medium"),
    ):
        if field in rule and counts.get(sev_key, 0) > int(rule[field]):
            reasons.append(f"{sev_key}={counts.get(sev_key, 0)} > {field}={rule[field]}")

    return len(reasons) == 0, reasons


def run_quality_gate(
    reports_dir: Path,
    policy_path: Path,
    exceptions_path: Path,
    today: dt.date | None = None,
) -> tuple[int, dict[str, Any], str]:
    """Run full Quality Gate evaluation and return (exit_code, metrics, markdown)."""
    today = today or dt.date.today()
    policy = load_yaml(policy_path)
    exceptions_cfg = load_yaml(exceptions_path)
    mode = str(policy.get("mode", "blocking")).lower()
    thresholds = policy.get("thresholds", {})

    active_exceptions, expired_exceptions = evaluate_exceptions(exceptions_cfg, today)

    parsers = {
        "gitleaks": (reports_dir / "gitleaks.json", parse_gitleaks),
        "semgrep": (reports_dir / "semgrep.json", parse_semgrep),
        "trivy-fs": (reports_dir / "trivy-fs.json", lambda d: parse_trivy(d, "trivy-fs")),
        "trivy-image": (
            reports_dir / "trivy-image.json",
            lambda d: parse_trivy(d, "trivy-image"),
        ),
        "checkov": (reports_dir / "checkov.json", parse_checkov),
        "owasp-zap": (reports_dir / "zap-report.json", parse_zap),
    }

    stage_results: dict[str, Any] = {}
    overall_passed = True

    for stage_name, rule in thresholds.items():
        tool = str(rule.get("tool", stage_name))
        report_file, parser = parsers.get(tool, (reports_dir / f"{tool}.json", lambda _d: []))
        raw_data = load_json(report_file)
        findings = parser(raw_data)
        counts, suppressed = summarize_findings(findings, active_exceptions)
        passed, reasons = evaluate_stage(stage_name, rule, counts)
        if not passed:
            overall_passed = False

        stage_results[stage_name] = {
            "tool": tool,
            "report_present": report_file.exists(),
            "counts": counts,
            "suppressed": suppressed,
            "passed": passed,
            "reasons": reasons,
        }

    if expired_exceptions:
        overall_passed = False

    metrics = {
        "evaluated_at": today.isoformat(),
        "mode": mode,
        "decision": "PASS" if overall_passed else "FAIL",
        "expired_exceptions": expired_exceptions,
        "stages": stage_results,
    }

    lines = [
        "## Rapport Quality Gate DevSecOps",
        f"- **Mode :** `{mode}`",
        f"- **Décision globale :** **{'PASS ✅' if overall_passed else 'FAIL ❌'}**",
        "",
        "| Étape | Outil | Rapport | CRITICAL | HIGH | MEDIUM | LOW | Exceptions | Statut |",
        "|---|---|---|---:|---:|---:|---:|---:|---|",
    ]
    for stage_name, res in stage_results.items():
        c = res["counts"]
        status = "✅ OK" if res["passed"] else f"❌ {', '.join(res['reasons'])}"
        present = "Oui" if res["report_present"] else "Absent"
        lines.append(
            f"| {stage_name} | {res['tool']} | {present} | {c['CRITICAL']} | "
            f"{c['HIGH']} | {c['MEDIUM']} | {c['LOW']} | {res['suppressed']} | {status} |"
        )

    if expired_exceptions:
        lines.append("")
        lines.append("### ⚠️ Exceptions expirées (blocage automatique)")
        for exc in expired_exceptions:
            lines.append(
                f"- `{exc.get('id', '?')}` ({exc.get('tool')}/{exc.get('rule_id')}) "
                f"expirée le `{exc.get('expires_at')}`"
            )

    markdown = "\n".join(lines) + "\n"
    exit_code = 0 if (overall_passed or mode == "audit") else 1
    return exit_code, metrics, markdown


def main() -> int:
    parser = argparse.ArgumentParser(description="Évaluation du Quality Gate DevSecOps")
    parser.add_argument("--reports-dir", type=Path, default=Path("reports"))
    parser.add_argument("--policy", type=Path, default=Path("security/policy.yml"))
    parser.add_argument("--exceptions", type=Path, default=Path("security/exceptions.yml"))
    args = parser.parse_args()

    args.reports_dir.mkdir(parents=True, exist_ok=True)
    exit_code, metrics, markdown = run_quality_gate(
        args.reports_dir, args.policy, args.exceptions
    )

    (args.reports_dir / "metrics.json").write_text(
        json.dumps(metrics, indent=2, ensure_ascii=False), encoding="utf-8"
    )
    (args.reports_dir / "summary.md").write_text(markdown, encoding="utf-8")

    summary_path = os.environ.get("GITHUB_STEP_SUMMARY")
    if summary_path:
        with Path(summary_path).open("a", encoding="utf-8") as handle:
            handle.write(markdown)

    print(markdown)
    return exit_code


if __name__ == "__main__":
    sys.exit(main())
