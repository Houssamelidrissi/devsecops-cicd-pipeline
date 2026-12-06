from __future__ import annotations

import datetime as dt
import json
from pathlib import Path

from scripts.quality_gate import run_quality_gate


def _write_policy(path: Path, mode: str = "blocking") -> None:
    path.write_text(
        f"""mode: {mode}
thresholds:
  secrets:
    tool: gitleaks
    max_total: 0
  container:
    tool: trivy-image
    max_critical: 0
    max_high: 0
""",
        encoding="utf-8",
    )


def test_clean_reports_pass(tmp_path: Path):
    reports = tmp_path / "reports"
    reports.mkdir()
    (reports / "gitleaks.json").write_text("[]", encoding="utf-8")
    (reports / "trivy-image.json").write_text(json.dumps({"Results": []}), encoding="utf-8")

    policy = tmp_path / "policy.yml"
    exceptions = tmp_path / "exceptions.yml"
    _write_policy(policy, "blocking")
    exceptions.write_text("exceptions: []\n", encoding="utf-8")

    code, metrics, _ = run_quality_gate(reports, policy, exceptions, dt.date(2026, 12, 6))
    assert code == 0
    assert metrics["decision"] == "PASS"


def test_critical_vuln_blocks_in_blocking_mode(tmp_path: Path):
    reports = tmp_path / "reports"
    reports.mkdir()
    (reports / "gitleaks.json").write_text("[]", encoding="utf-8")
    (reports / "trivy-image.json").write_text(
        json.dumps(
            {
                "Results": [
                    {
                        "Vulnerabilities": [
                            {"VulnerabilityID": "CVE-2026-9999", "Severity": "CRITICAL"}
                        ]
                    }
                ]
            }
        ),
        encoding="utf-8",
    )

    policy = tmp_path / "policy.yml"
    exceptions = tmp_path / "exceptions.yml"
    _write_policy(policy, "blocking")
    exceptions.write_text("exceptions: []\n", encoding="utf-8")

    code, metrics, _ = run_quality_gate(reports, policy, exceptions, dt.date(2026, 12, 6))
    assert code == 1
    assert metrics["decision"] == "FAIL"


def test_active_exception_suppresses_and_expired_fails(tmp_path: Path):
    reports = tmp_path / "reports"
    reports.mkdir()
    (reports / "gitleaks.json").write_text("[]", encoding="utf-8")
    (reports / "trivy-image.json").write_text(
        json.dumps(
            {
                "Results": [
                    {
                        "Vulnerabilities": [
                            {"VulnerabilityID": "CVE-2026-1111", "Severity": "HIGH"}
                        ]
                    }
                ]
            }
        ),
        encoding="utf-8",
    )

    policy = tmp_path / "policy.yml"
    exceptions = tmp_path / "exceptions.yml"
    _write_policy(policy, "blocking")
    exceptions.write_text(
        """exceptions:
  - id: "EXC-TEST"
    tool: "trivy-image"
    rule_id: "CVE-2026-1111"
    reason: "Faux positif documenté"
    approved_by: "Lead Sec"
    expires_at: "2026-12-31"
""",
        encoding="utf-8",
    )

    code_ok, metrics_ok, _ = run_quality_gate(reports, policy, exceptions, dt.date(2026, 12, 6))
    assert code_ok == 0
    assert metrics_ok["stages"]["container"]["suppressed"] == 1

    code_expired, metrics_exp, _ = run_quality_gate(
        reports, policy, exceptions, dt.date(2027, 1, 5)
    )
    assert code_expired == 1
    assert metrics_exp["decision"] == "FAIL"
    assert len(metrics_exp["expired_exceptions"]) == 1
