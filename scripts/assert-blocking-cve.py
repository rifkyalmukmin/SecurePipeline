#!/usr/bin/env python3
"""Gagal bila laporan Trivy tidak berisi CVE CRITICAL yang sudah punya perbaikan."""

from __future__ import annotations

import json
import sys
from pathlib import Path


def main() -> None:
    path = Path(sys.argv[1])
    document = json.loads(path.read_text(encoding="utf-8"))
    found = []
    for result in document.get("Results") or []:
        for vuln in result.get("Vulnerabilities") or []:
            if vuln.get("Severity") == "CRITICAL" and vuln.get("FixedVersion"):
                found.append(vuln)
    if not found:
        sys.exit(f"{path} tidak berisi CRITICAL dengan perbaikan. Kontrol negatif rusak.")
    for vuln in found:
        print(
            f"gate menahan {vuln.get('VulnerabilityID')} "
            f"{vuln.get('PkgName')} {vuln.get('InstalledVersion')} -> {vuln.get('FixedVersion')}"
        )


if __name__ == "__main__":
    main()
