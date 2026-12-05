#!/usr/bin/env python3
"""Zero-dependency SBOM (CycloneDX) & Dependency Supply-Chain Security Auditor."""

from __future__ import annotations

import argparse
import json
import re
import sys
from pathlib import Path

KNOWN_VULN_PACKAGES = {
    "log4j-core": ("2.17.1", "CVE-2021-44228", "CRITICAL", "Remote Code Execution via JNDI lookup."),
    "pyyaml": ("5.4", "CVE-2020-14343", "CRITICAL", "Arbitrary code execution via unsafe yaml.load()."),
    "urllib3": ("1.26.18", "CVE-2023-45803", "MEDIUM", "Request body not stripped on cross-origin redirect."),
    "lodash": ("4.17.21", "CVE-2021-23337", "HIGH", "Command injection via template function."),
}

TYPOSQUAT_WATCHLIST = {
    "reqeusts": "requests",
    "python-dateutils": "python-dateutil",
    "urllib": "urllib3",
    "cryptograpy": "cryptography",
    "coloramma": "colorama",
}


def parse_version(ver: str) -> tuple[int, ...]:
    nums = re.findall(r"\d+", ver)
    return tuple(int(n) for n in nums[:3]) if nums else (0,)


def audit_cyclonedx(sbom_path: Path) -> list[dict]:
    findings: list[dict] = []
    data = json.loads(sbom_path.read_text(encoding="utf-8"))

    metadata = data.get("metadata", {})
    if not metadata.get("timestamp") or not metadata.get("component"):
        findings.append(
            {
                "rule_id": "SBOM-001",
                "severity": "MEDIUM",
                "component": sbom_path.name,
                "title": "Incomplete NTIA SBOM Metadata",
                "detail": "Missing required CycloneDX metadata.timestamp or primary metadata.component.",
                "remediation": "Generate CycloneDX 1.5+ SBOMs with full supplier, timestamp, and root component metadata.",
            }
        )

    for comp in data.get("components", []):
        name = str(comp.get("name", "")).lower()
        version = str(comp.get("version", ""))
        purl = str(comp.get("purl", ""))
        hashes = comp.get("hashes", [])

        if not purl:
            findings.append(
                {
                    "rule_id": "SBOM-002",
                    "severity": "LOW",
                    "component": f"{name}@{version}",
                    "title": "Missing Package URL (purl) Identifier",
                    "detail": "Component lacks a standardized purl for automated CVE/KEV correlation.",
                    "remediation": "Include canonical pkg: purl identifiers for every SBOM component.",
                }
            )

        if not hashes:
            findings.append(
                {
                    "rule_id": "SBOM-003",
                    "severity": "MEDIUM",
                    "component": f"{name}@{version}",
                    "title": "Missing Cryptographic Component Hash",
                    "detail": "Component has no SHA-256 integrity digest recorded in SBOM.",
                    "remediation": "Record SHA-256 artifact hashes to detect upstream package tampering.",
                }
            )

        if name in TYPOSQUAT_WATCHLIST:
            findings.append(
                {
                    "rule_id": "SCA-001",
                    "severity": "CRITICAL",
                    "component": f"{name}@{version}",
                    "title": "Suspected Typosquatted Dependency",
                    "detail": f"Package '{name}' closely mimics legitimate package '{TYPOSQUAT_WATCHLIST[name]}'.",
                    "remediation": f"Remove '{name}' immediately, audit build hosts, and replace with '{TYPOSQUAT_WATCHLIST[name]}'.",
                }
            )

        if name in KNOWN_VULN_PACKAGES and version:
            fixed_ver, cve, sev, desc = KNOWN_VULN_PACKAGES[name]
            if parse_version(version) < parse_version(fixed_ver):
                findings.append(
                    {
                        "rule_id": "SCA-002",
                        "severity": sev,
                        "component": f"{name}@{version}",
                        "title": f"Vulnerable Dependency ({cve})",
                        "detail": f"{desc} Installed {version} < fixed {fixed_ver}.",
                        "remediation": f"Upgrade {name} to >= {fixed_ver}.",
                    }
                )

    return findings


def audit_requirements(req_path: Path) -> list[dict]:
    findings: list[dict] = []
    for line_no, raw in enumerate(req_path.read_text(encoding="utf-8").splitlines(), start=1):
        line = raw.strip()
        if not line or line.startswith("#"):
            continue
        if "==" not in line:
            pkg = re.split(r"[><=~!]", line)[0].strip()
            findings.append(
                {
                    "rule_id": "SCA-003",
                    "severity": "HIGH",
                    "component": line,
                    "title": "Unpinned Dependency Version Specifier",
                    "detail": f"Line {line_no} in {req_path.name} allows floating upstream versions.",
                    "remediation": f"Pin exact version (e.g., {pkg}==<verified_version>) with --require-hashes.",
                }
            )
    return findings


def run_audit(target: Path) -> dict:
    findings: list[dict] = []
    files = [target] if target.is_file() else sorted(target.rglob("*"))
    scanned = 0

    for f in files:
        if f.name.endswith("sbom.json") or f.suffix == ".json":
            scanned += 1
            findings.extend(audit_cyclonedx(f))
        elif f.name == "requirements.txt":
            scanned += 1
            findings.extend(audit_requirements(f))

    return {
        "target": str(target),
        "files_scanned": scanned,
        "total_findings": len(findings),
        "critical_count": sum(1 for x in findings if x["severity"] == "CRITICAL"),
        "high_count": sum(1 for x in findings if x["severity"] == "HIGH"),
        "findings": findings,
    }


def main() -> int:
    parser = argparse.ArgumentParser(
        description="Audit CycloneDX SBOMs and dependency manifests for supply-chain risks."
    )
    parser.add_argument("target", nargs="?", default="samples", help="File or directory to audit")
    parser.add_argument("-o", "--output", help="Optional path to save JSON report")
    parser.add_argument(
        "--fail-on-critical",
        action="store_true",
        help="Exit with code 1 if CRITICAL findings are detected",
    )
    args = parser.parse_args()

    report = run_audit(Path(args.target))
    rendered = json.dumps(report, indent=2)
    print(rendered)

    if args.output:
        Path(args.output).write_text(rendered + "\n", encoding="utf-8")

    if args.fail_on_critical and report["critical_count"] > 0:
        return 1
    return 0


if __name__ == "__main__":
    sys.exit(main())
