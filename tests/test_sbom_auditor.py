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
    report = sbom_auditor.run_audit(req)
    assert report["total_findings"] == 0
