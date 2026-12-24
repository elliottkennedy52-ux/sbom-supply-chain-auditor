#!/usr/bin/env python3
"""Zero-dependency SBOM (CycloneDX), VEX, and CSAF 2.0 Supply-Chain Security Auditor."""

from __future__ import annotations

import argparse
import json
import re
import sys
import uuid
from datetime import UTC, datetime
from pathlib import Path

KNOWN_VULN_PACKAGES = {
    "log4j-core": {"fixed": "2.17.1", "cve": "CVE-2021-44228", "severity": "CRITICAL", "cvss": 10.0, "cwe": "CWE-917", "desc": "Remote Code Execution via JNDI lookup."},
    "pyyaml": {"fixed": "5.4", "cve": "CVE-2020-14343", "severity": "CRITICAL", "cvss": 9.8, "cwe": "CWE-502", "desc": "Arbitrary code execution via unsafe yaml.load()."},
    "urllib3": {"fixed": "1.26.18", "cve": "CVE-2023-45803", "severity": "MEDIUM", "cvss": 4.2, "cwe": "CWE-200", "desc": "Request body not stripped on cross-origin redirect."},
    "lodash": {"fixed": "4.17.21", "cve": "CVE-2021-23337", "severity": "HIGH", "cvss": 7.2, "cwe": "CWE-78", "desc": "Command injection via template function."},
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
        findings.append({"rule_id": "SBOM-001", "severity": "MEDIUM", "component": sbom_path.name, "title": "Incomplete NTIA SBOM Metadata", "detail": "Missing required CycloneDX metadata.timestamp or primary metadata.component.", "remediation": "Generate CycloneDX 1.5+ SBOMs with full supplier, timestamp, and root component metadata."})
    for comp in data.get("components", []):
        name = str(comp.get("name", "")).lower()
        version = str(comp.get("version", ""))
        purl = str(comp.get("purl", ""))
        hashes = comp.get("hashes", [])
        if not purl:
            findings.append({"rule_id": "SBOM-002", "severity": "LOW", "component": f"{name}@{version}", "title": "Missing Package URL (purl) Identifier", "detail": "Component lacks a standardized purl for automated CVE/KEV correlation.", "remediation": "Include canonical pkg: purl identifiers for every SBOM component."})
        if not hashes:
            findings.append({"rule_id": "SBOM-003", "severity": "MEDIUM", "component": f"{name}@{version}", "title": "Missing Cryptographic Component Hash", "detail": "Component has no SHA-256 integrity digest recorded in SBOM.", "remediation": "Record SHA-256 artifact hashes to detect upstream package tampering."})
        if name in TYPOSQUAT_WATCHLIST:
            findings.append({"rule_id": "SCA-001", "severity": "CRITICAL", "component": f"{name}@{version}", "title": "Suspected Typosquatted Dependency", "detail": f"Package '{name}' closely mimics legitimate package '{TYPOSQUAT_WATCHLIST[name]}'.", "remediation": f"Remove '{name}' immediately, audit build hosts, and replace with '{TYPOSQUAT_WATCHLIST[name]}'."})
        if name in KNOWN_VULN_PACKAGES and version:
            meta = KNOWN_VULN_PACKAGES[name]
            if parse_version(version) < parse_version(meta["fixed"]):
                findings.append({"rule_id": "SCA-002", "severity": meta["severity"], "component": f"{name}@{version}", "cve": meta["cve"], "cwe": meta["cwe"], "cvss": meta["cvss"], "purl": purl or f"pkg:generic/{name}@{version}", "title": f"Vulnerable Dependency ({meta['cve']})", "detail": f"{meta['desc']} Installed {version} < fixed {meta['fixed']}.", "remediation": f"Upgrade {name} to >= {meta['fixed']}."})
    return findings


def audit_requirements(req_path: Path) -> list[dict]:
    findings: list[dict] = []
    for line_no, raw in enumerate(req_path.read_text(encoding="utf-8").splitlines(), start=1):
        line = raw.strip()
        if not line or line.startswith("#"):
            continue
        if "==" not in line:
            pkg = re.split(r"[><=~!]", line)[0].strip()
            findings.append({"rule_id": "SCA-003", "severity": "HIGH", "component": line, "title": "Unpinned Dependency Version Specifier", "detail": f"Line {line_no} in {req_path.name} allows floating upstream versions.", "remediation": f"Pin exact version (e.g., {pkg}==<verified_version>) with --require-hashes."})
    return findings


def build_cyclonedx_vex(report: dict, product_name: str = "enterprise-service") -> dict:
    now = datetime.now(UTC).strftime("%Y-%m-%dT%H:%M:%SZ")
    vulns = [{"id": i["cve"], "source": {"name": "NVD", "url": f"https://nist.gov{i['cve']}"}, "ratings": [{"score": i["cvss"], "severity": i["severity"].lower(), "method": "CVSSv31"}], "cwes": [int(i["cwe"].split("-")[1])], "description": i["detail"], "recommendation": i["remediation"], "analysis": {"state": "exploitable", "justification": "requires_environment", "response": ["update"], "detail": f"Confirmed vulnerable dependency {i['component']} present in SBOM."}, "affects": [{"ref": i["purl"]}]} for i in report["findings"] if i.get("cve")]
    return {"bomFormat": "CycloneDX", "specVersion": "1.5", "serialNumber": f"urn:uuid:{uuid.uuid4()}", "version": 1, "metadata": {"timestamp": now, "component": {"type": "application", "name": product_name, "version": "1.0.0"}}, "vulnerabilities": vulns}


def build_csaf_advisory(report: dict, publisher: str = "Product Security Incident Response Team") -> dict:
    now = datetime.now(UTC).strftime("%Y-%m-%dT%H:%M:%SZ")
    branches, csaf_vulns = [], []
    for idx, i in enumerate([f for f in report["findings"] if f.get("cve")], start=1):
        pid = f"CSAFPID-{idx:04d}"
        branches.append({"category": "product_version", "name": i["component"], "product": {"name": i["component"], "product_id": pid, "product_identification_helper": {"purl": i["purl"]}}})
        csaf_vulns.append({"cve": i["cve"], "cwe": {"id": i["cwe"], "name": f"Weakness mapped to {i['cwe']}"}, "notes": [{"category": "description", "text": i["detail"]}], "scores": [{"products": [pid], "cvss_v3": {"version": "3.1", "baseScore": i["cvss"], "baseSeverity": i["severity"]}}], "product_status": {"known_affected": [pid]}, "remediations": [{"category": "vendor_fix", "details": i["remediation"], "product_ids": [pid]}]})
    return {"document": {"category": "csaf_security_advisory", "csaf_version": "2.0", "title": f"Automated Supply-Chain Advisory ({report['target']})", "publisher": {"category": "vendor", "name": publisher, "namespace": "https://security.local"}, "tracking": {"id": f"ADV-{datetime.now(UTC).strftime('%Y%m%d')}-001", "status": "final", "version": "1", "initial_release_date": now, "current_release_date": now}}, "product_tree": {"branches": branches}, "vulnerabilities": csaf_vulns}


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
    return {"target": str(target), "files_scanned": scanned, "total_findings": len(findings), "critical_count": sum(1 for x in findings if x["severity"] == "CRITICAL"), "high_count": sum(1 for x in findings if x["severity"] == "HIGH"), "findings": findings}


def main() -> int:
    parser = argparse.ArgumentParser(description="Audit CycloneDX SBOMs/manifests and emit CycloneDX VEX & CSAF 2.0 advisories.")
    parser.add_argument("target", nargs="?", default="samples", help="File or directory to audit")
    parser.add_argument("-o", "--output", help="Optional path to save JSON audit report")
    parser.add_argument("--vex-out", help="Optional path to export CycloneDX 1.5 VEX JSON")
    parser.add_argument("--csaf-out", help="Optional path to export OASIS CSAF 2.0 Security Advisory JSON")
    parser.add_argument("--fail-on-critical", action="store_true", help="Exit with code 1 if CRITICAL findings are detected")
    args = parser.parse_args()
    report = run_audit(Path(args.target))
    rendered = json.dumps(report, indent=2)
    print(rendered)
    if args.output:
        Path(args.output).write_text(rendered + "\n", encoding="utf-8")
    if args.vex_out:
        Path(args.vex_out).write_text(json.dumps(build_cyclonedx_vex(report), indent=2) + "\n", encoding="utf-8")
    if args.csaf_out:
        Path(args.csaf_out).write_text(json.dumps(build_csaf_advisory(report), indent=2) + "\n", encoding="utf-8")
    return 1 if args.fail_on_critical and report["critical_count"] > 0 else 0


if __name__ == "__main__":
    sys.exit(main())
