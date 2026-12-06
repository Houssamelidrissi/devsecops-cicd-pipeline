from __future__ import annotations

import argparse
import base64
import json
import os
import sys
import urllib.error
import urllib.parse
import urllib.request
from pathlib import Path
from typing import Any


def fetch_sonar_json(base_url: str, token: str, endpoint: str) -> dict[str, Any]:
    """Perform an authenticated GET request against the SonarQube Web API."""
    url = f"{base_url.rstrip('/')}{endpoint}"
    creds = base64.b64encode(f"{token}:".encode()).decode("ascii")
    req = urllib.request.Request(
        url,
        method="GET",
        headers={"Authorization": f"Basic {creds}", "Accept": "application/json"},
    )
    with urllib.request.urlopen(req, timeout=30) as resp:
        return json.loads(resp.read().decode("utf-8"))


def collect_sonarqube_summary(
    base_url: str,
    token: str,
    project_key: str,
) -> dict[str, Any]:
    """Fetch Quality Gate status and security measures from SonarQube."""
    q_proj = urllib.parse.urlencode({"projectKey": project_key})
    qg = fetch_sonar_json(base_url, token, f"/api/qualitygates/project_status?{q_proj}")

    q_meas = urllib.parse.urlencode(
        {
            "component": project_key,
            "metricKeys": "bugs,vulnerabilities,security_hotspots,code_smells,security_rating",
        }
    )
    measures_raw = fetch_sonar_json(base_url, token, f"/api/measures/component?{q_meas}")
    measures = {
        m["metric"]: m.get("value")
        for m in measures_raw.get("component", {}).get("measures", [])
    }

    return {
        "project_key": project_key,
        "quality_gate_status": qg.get("projectStatus", {}).get("status", "UNKNOWN"),
        "measures": measures,
    }


def main() -> int:
    parser = argparse.ArgumentParser(description="Synchronisation des métriques SonarQube")
    parser.add_argument("--project-key", default="devsecops-cicd-pipeline")
    parser.add_argument("--output", type=Path, default=Path("reports/sonarqube.json"))
    args = parser.parse_args()

    base_url = os.environ.get("SONAR_HOST_URL", "").strip()
    token = os.environ.get("SONAR_TOKEN", "").strip()
    if not base_url or not token:
        print("SONAR_HOST_URL / SONAR_TOKEN non définis — synchronisation SonarQube ignorée.")
        return 0

    try:
        summary = collect_sonarqube_summary(base_url, token, args.project_key)
    except urllib.error.URLError as exc:
        print(f"[WARN] Impossible de joindre SonarQube : {exc}", file=sys.stderr)
        return 0

    args.output.parent.mkdir(parents=True, exist_ok=True)
    args.output.write_text(json.dumps(summary, indent=2, ensure_ascii=False), encoding="utf-8")

    md = (
        f"\n### Résumé SonarQube (`{summary['project_key']}`)\n"
        f"- **Quality Gate SonarQube :** `{summary['quality_gate_status']}`\n"
        f"- **Mesures :** `{json.dumps(summary['measures'], ensure_ascii=False)}`\n"
    )
    print(md)

    summary_path = os.environ.get("GITHUB_STEP_SUMMARY")
    if summary_path:
        with Path(summary_path).open("a", encoding="utf-8") as handle:
            handle.write(md)

    return 0


if __name__ == "__main__":
    sys.exit(main())
