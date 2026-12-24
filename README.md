# sbom-supply-chain-auditor

Zero-dependency Python CLI Software Composition Analysis (SCA), SBOM auditor, and **PSIRT / Vulnerability Management Advisory Generator** that inspects **CycloneDX SBOMs (`sbom.json`)** and **`requirements.txt`** manifests, and exports **CycloneDX 1.5 VEX** and **OASIS CSAF 2.0** security advisories with CWE and CVSS v3.1 mapping.

## Audit Rules & Standards Covered

| Rule / Standard | Severity / Format | Check / Output |
| :--- | :--- | :--- |
| `SBOM-001` | MEDIUM | Incomplete NTIA SBOM metadata (`timestamp` / root `component`) |
| `SBOM-002` | LOW | Missing standardized Package URL (`purl`) identifier |
| `SBOM-003` | MEDIUM | Missing cryptographic SHA-256 component integrity hash |
| `SCA-001` | CRITICAL | Suspected typosquatted dependency lookalike (`reqeusts`, `cryptograpy`, etc.) |
| `SCA-002` | CRITICAL/HIGH | Known vulnerable dependency version (`CVE-2021-44228`, `CVE-2020-14343`, etc.) |
| `SCA-003` | HIGH | Unpinned dependency version specifier (`>=`, `~=`, floating versions) |
| **CycloneDX 1.5 VEX** | `--vex-out` | Machine-readable Vulnerability Exploitability eXchange (`exploitable`, `purl`, CVSS) |
| **OASIS CSAF 2.0** | `--csaf-out` | Common Security Advisory Framework 2.0 JSON (`CWE`, `CVSS v3.1`, `known_affected`) |

## Quick Start
```bash
# Audit sample CycloneDX SBOM and requirements.txt
python3 sbom_auditor.py samples

# Export CycloneDX 1.5 VEX and OASIS CSAF 2.0 advisories
python3 sbom_auditor.py samples --vex-out /tmp/vex.json --csaf-out /tmp/csaf.json

# Enforce a CI/CD gate (exits non-zero on CRITICAL findings)
python3 sbom_auditor.py samples --fail-on-critical

# Run unit tests and linter
python3 -m pytest -v
ruff check .
```
