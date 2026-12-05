# sbom-supply-chain-auditor

Zero-dependency Python CLI Software Composition Analysis (SCA) & SBOM auditor that inspects **CycloneDX SBOMs (`sbom.json`)** and **`requirements.txt`** manifests for NTIA minimum-element compliance gaps, typosquatted dependencies, known vulnerable packages, and unpinned version specifiers.

## Audit Rules Covered

| Rule ID | Severity | Check |
| :--- | :--- | :--- |
| `SBOM-001` | MEDIUM | Incomplete NTIA SBOM metadata (`timestamp` / root `component`) |
| `SBOM-002` | LOW | Missing standardized Package URL (`purl`) identifier |
| `SBOM-003` | MEDIUM | Missing cryptographic SHA-256 component integrity hash |
| `SCA-001` | CRITICAL | Suspected typosquatted dependency lookalike (`reqeusts`, `cryptograpy`, etc.) |
| `SCA-002` | CRITICAL/HIGH | Known vulnerable dependency version (`CVE-2021-44228`, `CVE-2020-14343`, etc.) |
| `SCA-003` | HIGH | Unpinned dependency version specifier (`>=`, `~=`, floating versions) |

## Quick Start
```bash
# Audit sample CycloneDX SBOM and requirements.txt
python3 sbom_auditor.py samples

# Enforce a CI/CD gate (exits non-zero on CRITICAL findings)
python3 sbom_auditor.py samples --fail-on-critical

# Run unit tests and linter
python3 -m pytest -v
ruff check .
```
