from __future__ import annotations

import argparse
import datetime as dt
import json
import os
import sys
import urllib.error
import urllib.request
from pathlib import Path


def upload_scan(
    base_url: str,
    api_key: str,
    scan_type: str,
    file_path: Path,
    engagement_id: int,
) -> None:
    """Upload a security scan report to DefectDojo API v2 using multipart/form-data."""
    boundary = "----DevSecOpsBoundary7d9f2a"
    url = f"{base_url.rstrip('/')}/api/v2/import-scan/"
    today = dt.date.today().isoformat()

    fields = {
        "scan_type": scan_type,
        "engagement": str(engagement_id),
        "scan_date": today,
        "active": "true",
        "verified": "false",
        "close_old_findings": "true",
    }

    body = bytearray()
    for name, value in fields.items():
        body.extend(f"--{boundary}\r\n".encode())
        body.extend(f'Content-Disposition: form-data; name="{name}"\r\n\r\n{value}\r\n'.encode())

    file_bytes = file_path.read_bytes()
    body.extend(f"--{boundary}\r\n".encode())
    body.extend(
        f'Content-Disposition: form-data; name="file"; filename="{file_path.name}"\r\n'.encode()
    )
    body.extend(b"Content-Type: application/json\r\n\r\n")
    body.extend(file_bytes)
    body.extend(f"\r\n--{boundary}--\r\n".encode())

    req = urllib.request.Request(
        url,
        data=bytes(body),
        method="POST",
        headers={
            "Authorization": f"Token {api_key}",
            "Content-Type": f"multipart/form-data; boundary={boundary}",
        },
    )

    with urllib.request.urlopen(req, timeout=30) as resp:
        result = json.loads(resp.read().decode("utf-8"))
        print(f"[OK] {scan_type} -> DefectDojo test_id={result.get('test')}")


def main() -> int:
    parser = argparse.ArgumentParser(description="Export des rapports vers DefectDojo")
    parser.add_argument("--reports-dir", type=Path, default=Path("reports"))
    parser.add_argument("--engagement-id", type=int, default=1)
    args = parser.parse_args()

    base_url = os.environ.get("DEFECTDOJO_URL", "").strip()
    api_key = os.environ.get("DEFECTDOJO_API_KEY", "").strip()
    if not base_url or not api_key:
        print("DEFECTDOJO_URL / DEFECTDOJO_API_KEY non définis — export ignoré.")
        return 0

    scans = [
        ("Gitleaks Scan", args.reports_dir / "gitleaks.json"),
        ("Semgrep JSON Report", args.reports_dir / "semgrep.json"),
        ("Trivy Scan", args.reports_dir / "trivy-fs.json"),
        ("Trivy Scan", args.reports_dir / "trivy-image.json"),
        ("Checkov Scan", args.reports_dir / "checkov.json"),
        ("ZAP Scan", args.reports_dir / "zap-report.json"),
    ]

    for scan_type, report in scans:
        if not report.exists() or report.stat().st_size == 0:
            continue
        try:
            upload_scan(base_url, api_key, scan_type, report, args.engagement_id)
        except urllib.error.URLError as exc:
            print(f"[WARN] Échec upload {report.name} : {exc}", file=sys.stderr)

    return 0


if __name__ == "__main__":
    sys.exit(main())
