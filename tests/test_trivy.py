"""Unit tests for scanner.trivy."""

import json
from pathlib import Path

from scanner.trivy import (
    clean_trivy_target,
    extract_cvss,
    parse_trivy_report,
    parse_trivy_version,
)


def test_clean_trivy_target_strips_temp_sbom_prefix():
    assert clean_trivy_target("/out/sha256_abc.cdx.json (debian 13.7)") == "debian 13.7"
    assert clean_trivy_target("C:\\tmp\\img.cdx.json (alpine 3.21.3)") == "alpine 3.21.3"
    assert clean_trivy_target("usr/share/app/package-lock.json") == "usr/share/app/package-lock.json"
    assert clean_trivy_target("/out/test.cdx.json") == "sbom"


def test_extract_cvss_prefers_nvd_v3_then_highest_vendor_v3():
    cvss = {
        "redhat": {"V3Score": 7.8, "V3Vector": "CVSS:3.1/AV:L/..."},
        "nvd": {"V3Score": 9.8, "V3Vector": "CVSS:3.1/AV:N/..."},
    }
    score, vector = extract_cvss(cvss)
    assert score == 9.8
    assert vector == "CVSS:3.1/AV:N/..."

    score2, vector2 = extract_cvss({"ghsa": {"V3Score": 8.1, "V3Vector": "CVSS:3.1/G"}, "bitnami": {"V3Score": 6.5}})
    assert score2 == 8.1
    assert vector2 == "CVSS:3.1/G"

    assert extract_cvss({}) == (None, None)


def test_parse_trivy_version_handles_json_and_text():
    json_out = json.dumps({"Version": "0.77.0", "VulnerabilityDB": {"UpdatedAt": "2026-12-09T12:00:00Z"}})
    ver, db_at = parse_trivy_version(json_out)
    assert ver == "0.77.0"
    assert db_at == "2026-12-09T12:00:00Z"

    text_out = "Version: 0.77.0\nVulnerability DB:\n  UpdatedAt: 2026-12-09 12:00:00 +0000 UTC\n"
    ver2, db_at2 = parse_trivy_version(text_out)
    assert ver2 == "0.77.0"
    assert "2026-12-09" in (db_at2 or "")


def test_parse_trivy_report_extracts_vulns_dedupes_and_counts():
    raw = {
        "Metadata": {
            "OS": {"Family": "debian", "Name": "13.7"},
            "RepoDigests": ["ghcr.io/nethserver/dnsmasq-server@sha256:2479d4"],
        },
        "Results": [
            {
                "Target": "/out/dnsmasq.cdx.json (debian 13.7)",
                "Class": "os-pkgs",
                "Type": "debian",
                "Vulnerabilities": [
                    {
                        "VulnerabilityID": "CVE-2026-143951",
                        "PkgName": "dbus",
                        "InstalledVersion": "1.16.2-2",
                        "FixedVersion": "1.16.6-0+deb13u1",
                        "Status": "fixed",
                        "Severity": "HIGH",
                        "Title": "Privilege escalation",
                        "Description": "Details here",
                        "PrimaryURL": "https://avd.aquasec.com/nvd/cve-2026-143951",
                        "CweIDs": ["CWE-269"],
                        "CVSS": {"nvd": {"V3Score": 8.4, "V3Vector": "CVSS:3.1/AV:L"}},
                    },
                    # Exact duplicate should be collapsed
                    {
                        "VulnerabilityID": "CVE-2026-143951",
                        "PkgName": "dbus",
                        "InstalledVersion": "1.16.2-2",
                        "FixedVersion": "1.16.6-0+deb13u1",
                        "Status": "fixed",
                        "Severity": "HIGH",
                    },
                    {
                        "VulnerabilityID": "CVE-2025-99999",
                        "PkgName": "openssl",
                        "InstalledVersion": "3.0.1",
                        "Status": "affected",
                        "Severity": "CRITICAL",
                        "Title": "Remote crash",
                        "CVSS": {"nvd": {"V3Score": 9.8, "V3Vector": "CVSS:3.1/AV:N"}},
                    },
                ],
            }
        ],
    }

    scan_result, cve_map = parse_trivy_report(
        image_ref="ghcr.io/nethserver/dnsmasq-server:1.3.5",
        raw_report=raw,
        digest=None,
        sbom_cached=True,
    )

    assert scan_result["status"] == "scanned"
    assert scan_result["os"] == "debian 13.7"
    assert scan_result["digest"] == "sha256:2479d4"
    assert len(scan_result["vulnerabilities"]) == 2
    assert scan_result["counts"]["CRITICAL"] == 1
    assert scan_result["counts"]["HIGH"] == 1
    assert scan_result["counts"]["total"] == 2
    assert scan_result["counts"]["fixable"] == 1
    assert scan_result["vulnerabilities"][0]["cve_id"] == "CVE-2025-99999"  # CRITICAL sorted first
    assert scan_result["vulnerabilities"][1]["target"] == "debian 13.7"
    assert "CVE-2026-143951" in cve_map
    assert cve_map["CVE-2026-143951"]["cvss_score"] == 8.4
