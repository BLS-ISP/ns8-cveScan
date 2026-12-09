"""Unit tests for scanner.report."""

import gzip
import json

from scanner.catalog import AppScanTarget, ForgeFetchResult
from scanner.report import build_report, update_stats, write_report_bundle


def _make_sample_inputs():
    catalog = {
        "generated_at": "2026-12-09T12:17:06+00:00",
        "forges": [
            {
                "id": "nethserver",
                "name": "NethServer (default)",
                "kind": "official",
                "url": "https://distfeed.nethserver.org/ns8/updates/",
                "alt_url": None,
                "homepage": "https://github.com/NethServer/ns8-repomd",
                "app_count": 2,
            }
        ],
    }
    forge_results = {
        "nethserver": ForgeFetchResult(forge_id="nethserver", status="ok", apps=[{"id": "a"}, {"id": "b"}])
    }
    targets = [
        AppScanTarget(
            app_id="nextcloud",
            module_id="nextcloud",
            name="Nextcloud",
            developer="NethServer",
            kind="official",
            forges=["nethserver"],
            categories=["collaboration"],
            description={"en": "Cloud storage"},
            code_url="https://github.com/NethServer/ns8-nextcloud",
            source="ghcr.io/nethserver/nextcloud",
            logo=None,
            stable="1.7.10",
            testing=None,
            scanned_version="1.7.10",
            released_at="2026-11-25T13:40:21Z",
            archived=False,
            rootfull=False,
            stars=42,
            images=["docker.io/redis:7.4.5-alpine", "ghcr.io/nethserver/nextcloud-app:1.7.10"],
            versions_scanned=[
                {
                    "tag": "1.7.10",
                    "channel": "stable",
                    "images": ["docker.io/redis:7.4.5-alpine", "ghcr.io/nethserver/nextcloud-app:1.7.10"],
                }
            ],
        ),
        AppScanTarget(
            app_id="cleanapp",
            module_id="cleanapp",
            name="CleanApp",
            developer="NethServer",
            kind="official",
            forges=["nethserver"],
            categories=["web"],
            description={"en": "Zero vulns"},
            code_url="https://github.com/NethServer/ns8-cleanapp",
            source="ghcr.io/nethserver/cleanapp",
            logo=None,
            stable="1.0.0",
            testing=None,
            scanned_version="1.0.0",
            released_at="2026-12-01T00:00:00Z",
            archived=False,
            rootfull=False,
            stars=10,
            images=["docker.io/clean:1.0"],
            versions_scanned=[{"tag": "1.0.0", "channel": "stable", "images": ["docker.io/clean:1.0"]}],
        ),
    ]
    image_results = {
        "docker.io/redis:7.4.5-alpine": {
            "ref": "docker.io/redis:7.4.5-alpine",
            "registry": "docker.io",
            "digest": "sha256:aaa",
            "status": "scanned",
            "error": None,
            "os": "alpine 3.21.3",
            "scanned_at": "2026-12-09T18:00:00+00:00",
            "sbom_cached": True,
            "counts": {"CRITICAL": 1, "HIGH": 0, "MEDIUM": 0, "LOW": 0, "UNKNOWN": 0, "total": 1, "fixable": 1, "kev": 0},
            "vulnerabilities": [
                {
                    "cve_id": "CVE-2025-11111",
                    "pkg_name": "openssl",
                    "installed_version": "3.0.1",
                    "fixed_version": "3.0.2",
                    "fixable": True,
                    "target": "alpine 3.21.3",
                    "target_type": "alpine",
                    "severity": "CRITICAL",
                    "cvss_score": 9.8,
                }
            ],
        },
        "ghcr.io/nethserver/nextcloud-app:1.7.10": {
            "ref": "ghcr.io/nethserver/nextcloud-app:1.7.10",
            "registry": "ghcr.io",
            "digest": "sha256:bbb",
            "status": "scanned",
            "error": None,
            "os": "alpine 3.21.3",
            "scanned_at": "2026-12-09T18:00:00+00:00",
            "sbom_cached": False,
            "counts": {"CRITICAL": 1, "HIGH": 1, "MEDIUM": 0, "LOW": 0, "UNKNOWN": 0, "total": 2, "fixable": 1, "kev": 0},
            "vulnerabilities": [
                {
                    "cve_id": "CVE-2025-11111",
                    "pkg_name": "openssl",
                    "installed_version": "3.0.1",
                    "fixed_version": "3.0.2",
                    "fixable": True,
                    "target": "alpine 3.21.3",
                    "target_type": "alpine",
                    "severity": "CRITICAL",
                    "cvss_score": 9.8,
                },
                {
                    "cve_id": "CVE-2025-22222",
                    "pkg_name": "php",
                    "installed_version": "8.3.1",
                    "fixed_version": None,
                    "fixable": False,
                    "target": "alpine 3.21.3",
                    "target_type": "alpine",
                    "severity": "HIGH",
                    "cvss_score": 7.5,
                },
            ],
        },
        "docker.io/clean:1.0": {
            "ref": "docker.io/clean:1.0",
            "registry": "docker.io",
            "digest": "sha256:ccc",
            "status": "scanned",
            "error": None,
            "os": "alpine 3.21.3",
            "scanned_at": "2026-12-09T18:00:00+00:00",
            "sbom_cached": True,
            "counts": {"CRITICAL": 0, "HIGH": 0, "MEDIUM": 0, "LOW": 0, "UNKNOWN": 0, "total": 0, "fixable": 0, "kev": 0},
            "vulnerabilities": [],
        },
    }
    cve_catalog = {
        "CVE-2025-11111": {"id": "CVE-2025-11111", "severity": "CRITICAL", "cvss_score": 9.8, "title": "OpenSSL RCE"},
        "CVE-2025-22222": {"id": "CVE-2025-22222", "severity": "HIGH", "cvss_score": 7.5, "title": "PHP Bug"},
    }
    kev_map = {
        "CVE-2025-11111": {"date_added": "2025-10-01", "due_date": "2025-10-22", "ransomware_use": "Known"}
    }
    return catalog, forge_results, targets, image_results, cve_catalog, kev_map


def test_build_report_aggregates_apps_cves_and_kev_correctly():
    catalog, forge_results, targets, image_results, cve_catalog, kev_map = _make_sample_inputs()
    report = build_report(
        catalog=catalog,
        catalog_url="https://nethserver.github.io/ns8-apps/catalog.json",
        forge_results=forge_results,
        targets=targets,
        image_results=image_results,
        cve_catalog=cve_catalog,
        kev_map=kev_map,
        trivy_version="0.77.0",
        db_updated_at="2026-12-09T12:00:00Z",
    )

    assert report["schema_version"] == "1.0.0"
    assert report["summary"]["apps_total"] == 2
    assert report["summary"]["images_scanned"] == 3
    assert report["summary"]["apps_with_critical"] == 1
    assert report["summary"]["apps_clean"] == 1
    assert report["summary"]["unique_cves"] == 2
    assert report["summary"]["unique_kev_cves"] == 1

    # KEV enrichment propagated to CVE catalog, image vulnerabilities, and app counts
    assert report["cves"]["CVE-2025-11111"]["kev"] is True
    assert report["cves"]["CVE-2025-22222"]["kev"] is False
    assert report["images"]["docker.io/redis:7.4.5-alpine"]["counts"]["kev"] == 1

    nc = next(a for a in report["apps"] if a["module_id"] == "nextcloud")
    assert nc["max_severity"] == "CRITICAL"
    assert nc["max_cvss"] == 9.8
    assert nc["counts"]["unique_cves"] == 2
    assert nc["counts"]["kev"] == 1
    assert nc["kev_cve_ids"] == ["CVE-2025-11111"]

    clean = next(a for a in report["apps"] if a["module_id"] == "cleanapp")
    assert clean["max_severity"] == "NONE"
    assert clean["counts"]["total"] == 0


def test_update_stats_appends_and_replaces_same_day_entry(tmp_path):
    catalog, forge_results, targets, image_results, cve_catalog, kev_map = _make_sample_inputs()
    report = build_report(
        catalog=catalog,
        catalog_url="https://example/catalog.json",
        forge_results=forge_results,
        targets=targets,
        image_results=image_results,
        cve_catalog=cve_catalog,
        kev_map=kev_map,
        generated_at="2026-12-09T18:00:00+00:00",
    )

    stats_file = tmp_path / "stats.json"
    update_stats(stats_file, report)
    update_stats(stats_file, report)  # Second run same day replaces instead of duplicating

    data = json.loads(stats_file.read_text(encoding="utf-8"))
    assert len(data["history"]) == 1
    assert data["history"][0]["date"] == "2026-12-09"
    assert data["history"][0]["unique_cves"] == 2
    assert data["history"][0]["apps_with_critical"] == 1


def test_write_report_bundle_creates_lean_index_details_and_full_gzip(tmp_path):
    catalog, forge_results, targets, image_results, cve_catalog, kev_map = _make_sample_inputs()
    full = build_report(
        catalog=catalog,
        catalog_url="https://example/catalog.json",
        forge_results=forge_results,
        targets=targets,
        image_results=image_results,
        cve_catalog=cve_catalog,
        kev_map=kev_map,
    )

    out_index = tmp_path / "docs" / "cve-report.json"
    written = write_report_bundle(out_index, full)

    index_data = json.loads(written["index"].read_text(encoding="utf-8"))
    assert "vulnerabilities" not in index_data["images"]["docker.io/redis:7.4.5-alpine"]
    assert index_data["images"]["docker.io/redis:7.4.5-alpine"]["packages"] == ["openssl"]
    detail_rel = index_data["images"]["docker.io/redis:7.4.5-alpine"]["detail_file"]
    detail_data = json.loads((tmp_path / "docs" / detail_rel).read_text(encoding="utf-8"))
    assert len(detail_data["vulnerabilities"]) == 1
    assert detail_data["vulnerabilities"][0]["cve_id"] == "CVE-2025-11111"

    with gzip.open(written["full_gzip"], "rt", encoding="utf-8") as fh:
        full_reloaded = json.load(fh)
    assert len(full_reloaded["images"]["docker.io/redis:7.4.5-alpine"]["vulnerabilities"]) == 1

