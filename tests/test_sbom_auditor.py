from pathlib import Path

import sbom_auditor


def test_samples_catch_vuln_typosquat_and_unpinned():
    report = sbom_auditor.run_audit(Path("samples"))
    assert report["files_scanned"] == 2
    assert report["critical_count"] == 2
    assert report["high_count"] == 1


def test_clean_pinned_requirements_passes(tmp_path: Path):
    req = tmp_path / "requirements.txt"
    req.write_text("requests==2.32.3\n")
    assert sbom_auditor.run_audit(req)["total_findings"] == 0


def test_vex_and_csaf_advisory_generation():
    report = sbom_auditor.run_audit(Path("samples"))
    vex = sbom_auditor.build_cyclonedx_vex(report, product_name="payment-api")
    assert vex["bomFormat"] == "CycloneDX" and vex["specVersion"] == "1.5"
    assert vex["vulnerabilities"][0]["id"] == "CVE-2020-14343"
    csaf = sbom_auditor.build_csaf_advisory(report)
    assert csaf["document"]["csaf_version"] == "2.0"
    assert csaf["vulnerabilities"][0]["cwe"]["id"] == "CWE-502"
