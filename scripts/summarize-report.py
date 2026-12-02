#!/usr/bin/env python3
"""Ringkas laporan Trivy atau Grype ke stdout dan GitHub Job Summary."""

from __future__ import annotations

import json
import os
import sys
from collections import Counter
from pathlib import Path


def as_list(value: object) -> list:
    return value if isinstance(value, list) else []


def summarize_trivy(document: dict) -> list[str]:
    vulns = []
    misconfigs = []
    secrets = []
    for result in as_list(document.get("Results")):
        vulns.extend(as_list(result.get("Vulnerabilities")))
        misconfigs.extend(as_list(result.get("Misconfigurations")))
        secrets.extend(as_list(result.get("Secrets")))

    lines = []
    if not vulns and not misconfigs and not secrets:
        lines.append("Tidak ada temuan pada scanner yang diminta.")
        return lines

    if vulns:
        counter: Counter[str] = Counter()
        for vuln in vulns:
            severity = str(vuln.get("Severity", "UNKNOWN"))
            state = "ada perbaikan" if vuln.get("FixedVersion") else "belum ada perbaikan"
            counter[f"{severity}, {state}"] += 1
        lines.extend(["| Kelompok CVE | Jumlah |", "| --- | ---: |"])
        for key, count in sorted(counter.items()):
            lines.append(f"| {key} | {count} |")
        lines.append("")
        blocking = [
            vuln
            for vuln in vulns
            if vuln.get("Severity") == "CRITICAL" and vuln.get("FixedVersion")
        ]
        if blocking:
            lines.append("Critical dengan perbaikan, kandidat pemblokir:")
            lines.append("")
            for vuln in blocking[:20]:
                lines.append(
                    f"- `{vuln.get('VulnerabilityID')}` {vuln.get('PkgName')} "
                    f"{vuln.get('InstalledVersion')} → {vuln.get('FixedVersion')}"
                )
            if len(blocking) > 20:
                lines.append(f"- … {len(blocking) - 20} lainnya")
            lines.append("")

    if misconfigs:
        counter = Counter(str(item.get("Severity", "UNKNOWN")) for item in misconfigs)
        lines.append("Misconfiguration: " + ", ".join(f"{k}={v}" for k, v in sorted(counter.items())))
        for item in misconfigs:
            if item.get("Severity") in {"HIGH", "CRITICAL"}:
                lines.append(f"- `{item.get('ID')}` {item.get('Title')}")
        lines.append("")

    if secrets:
        lines.append(f"Secret: {len(secrets)} temuan.")
        for item in secrets[:10]:
            lines.append(f"- `{item.get('RuleID')}` {item.get('Title')} ({item.get('Severity')})")
        lines.append("")
    return lines


def summarize_grype(document: dict) -> list[str]:
    matches = as_list(document.get("matches"))
    if not matches:
        return ["Grype tidak melaporkan kecocokan pada severity yang tersimpan."]
    counter: Counter[str] = Counter()
    for match in matches:
        vulnerability = match.get("vulnerability") or {}
        counter[str(vulnerability.get("severity", "Unknown"))] += 1
    lines = [
        "Grype adalah opini kedua dan tidak menggagalkan job.",
        "",
        "| Severity Grype | Jumlah |",
        "| --- | ---: |",
    ]
    for key, count in sorted(counter.items()):
        lines.append(f"| {key} | {count} |")
    return lines


def summarize(path: Path) -> list[str]:
    header = [f"### `{path}`", ""]
    if not path.exists():
        return header + ["Berkas tidak ada.", ""]
    document = json.loads(path.read_text(encoding="utf-8") or "{}")
    if isinstance(document.get("matches"), list) and "Results" not in document:
        body = summarize_grype(document)
    else:
        body = summarize_trivy(document)
    return header + body + [""]


def main() -> None:
    paths = [Path(argument) for argument in sys.argv[1:]]
    lines = ["## Laporan security", ""]
    if not paths:
        lines.append("Tidak ada berkas laporan yang diberikan.")
    for path in paths:
        lines.extend(summarize(path))
    text = "\n".join(lines).rstrip() + "\n"
    summary = os.environ.get("GITHUB_STEP_SUMMARY")
    if summary:
        with open(summary, "a", encoding="utf-8") as handle:
            handle.write(text)
            handle.write("\n")
    report = Path(os.environ.get("GATE_SUMMARY_PATH", "reports/gate-summary.md"))
    report.parent.mkdir(parents=True, exist_ok=True)
    report.write_text(text, encoding="utf-8")
    sys.stdout.write(text)


if __name__ == "__main__":
    main()
