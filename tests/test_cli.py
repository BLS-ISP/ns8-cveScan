"""End-to-end pipeline integration test for scanner.cli using local fixtures and a fake Trivy runner."""

import json

from scanner.cli import is_rate_limit_error, run_scan
from scanner.config import ScanConfig


class FakeFetcher:
    def __init__(self, mapping):
        self.mapping = mapping

    def get_json(self, url, timeout=30):
        return self.mapping[url]


class FakeRegistry:
    def resolve_digest(self, ref):
        return f"sha256:digest_for_{ref.replace('/', '_').replace(':', '_')}"


class FakeTrivy:
    def __init__(self):
        self.sbom_generations = []
        self.sbom_scans = []

    def version(self):
        return ("0.77.0", "2026-12-09T12:00:00Z")

    def download_db(self):
        return None

    def generate_sbom(self, image_ref, output_path):
        self.sbom_generations.append(image_ref)
        payload = {"bomFormat": "CycloneDX", "metadata": {"component": {"name": image_ref}}}
        output_path.write_text(json.dumps(payload), encoding="utf-8")

    def scan_sbom(self, sbom_path):
        self.sbom_scans.append(str(sbom_path))
        return {
            "Metadata": {"OS": {"Family": "alpine", "Name": "3.21.3"}},
            "Results": [
                {
                    "Target": f"{sbom_path} (alpine 3.21.3)",
                    "Class": "os-pkgs",
                    "Type": "alpine",
                    "Vulnerabilities": [
                        {
                            "VulnerabilityID": "CVE-2026-00001",
                            "PkgName": "zlib",
                            "InstalledVersion": "1.3.0",
                            "FixedVersion": "1.3.1",
                            "Status": "fixed",
                            "Severity": "HIGH",
                            "Title": "Heap overflow in zlib",
                            "CVSS": {"nvd": {"V3Score": 7.8, "V3Vector": "CVSS:3.1/AV:L"}},
                        }
                    ],
                }
            ],
        }


def test_run_scan_end_to_end_caches_sboms_and_respects_pull_budget(tmp_path):
    catalog_path = tmp_path / "catalog.json"
    catalog_path.write_text(
        json.dumps(
            {
                "generated_at": "2026-12-09T12:00:00+00:00",
                "forges": [
                    {
                        "id": "nethserver",
                        "name": "NethServer (default)",
                        "kind": "official",
                        "url": "https://forge.test/ns8/updates/",
                        "alt_url": None,
                        "app_count": 2,
                    }
                ],
                "apps": [
                    {
                        "id": "app1",
                        "variants": [
                            {
                                "module_id": "app1",
                                "forges": ["nethserver"],
                                "kind": "official",
                                "developer": "NethServer",
                                "name": "App One",
                                "stable": "1.0.0",
                                "testing": None,
                                "source": "ghcr.io/nethserver/app1",
                            }
                        ],
                    },
                    {
                        "id": "app2",
                        "variants": [
                            {
                                "module_id": "app2",
                                "forges": ["nethserver"],
                                "kind": "official",
                                "developer": "NethServer",
                                "name": "App Two",
                                "stable": "2.0.0",
                                "testing": None,
                                "source": "ghcr.io/nethserver/app2",
                            }
                        ],
                    },
                ],
            }
        ),
        encoding="utf-8",
    )

    fetcher = FakeFetcher(
        {
            "https://forge.test/ns8/updates/repodata.json": [
                {"id": "app1", "versions": [{"tag": "1.0.0", "labels": {"org.nethserver.images": "docker.io/img1:1.0"}}]},
                {"id": "app2", "versions": [{"tag": "2.0.0", "labels": {"org.nethserver.images": "docker.io/img2:2.0"}}]},
            ]
        }
    )

    trivy = FakeTrivy()
    out_file = tmp_path / "docs" / "cve-report.json"
    stats_file = tmp_path / "docs" / "stats.json"

    # First run with max_new_pulls=1 -> pulls img1, marks img2 pending
    cfg1 = ScanConfig(
        catalog_source=str(catalog_path),
        output_path=out_file,
        stats_path=stats_file,
        sbom_cache_dir=tmp_path / "sbom-cache",
        trivy_cache_dir=tmp_path / "trivy-cache",
        max_new_pulls=1,
        workers=2,
        skip_kev=True,
    )
    report1 = run_scan(cfg1, http=fetcher, registry=FakeRegistry(), trivy=trivy)
    assert report1["summary"]["images_scanned"] == 1
    assert report1["summary"]["images_pending"] == 1
    assert len(trivy.sbom_generations) == 1
    assert out_file.exists()
    assert stats_file.exists()

    # Second run with max_new_pulls=1 -> reuses cached img1 (0 pull!), pulls img2 -> 2/2 scanned!
    report2 = run_scan(cfg1, http=fetcher, registry=FakeRegistry(), trivy=trivy)
    assert report2["summary"]["images_scanned"] == 2
    assert report2["summary"]["images_pending"] == 0
    assert len(trivy.sbom_generations) == 2
    assert report2["images"]["docker.io/img1:1.0"]["sbom_cached"] is True
    assert report2["images"]["docker.io/img2:2.0"]["sbom_cached"] is False


def test_run_scan_dockerhub_budget_allows_ghcr_while_capping_docker_io(tmp_path):
    catalog_path = tmp_path / "catalog.json"
    catalog_path.write_text(
        json.dumps(
            {
                "generated_at": "2026-12-09T12:00:00+00:00",
                "forges": [{"id": "nethserver", "kind": "official", "url": "https://forge.test/ns8/updates/"}],
                "apps": [
                    {
                        "id": "mix",
                        "variants": [
                            {
                                "module_id": "mix",
                                "forges": ["nethserver"],
                                "kind": "official",
                                "developer": "NethServer",
                                "name": "Mix",
                                "stable": "1.0.0",
                                "testing": None,
                                "source": "ghcr.io/nethserver/mix",
                            }
                        ],
                    }
                ],
            }
        ),
        encoding="utf-8",
    )
    fetcher = FakeFetcher(
        {
            "https://forge.test/ns8/updates/repodata.json": [
                {
                    "id": "mix",
                    "versions": [
                        {
                            "tag": "1.0.0",
                            "labels": {
                                "org.nethserver.images": "docker.io/db:1 docker.io/redis:2 ghcr.io/nethserver/mix-app:1.0.0"
                            },
                        }
                    ],
                }
            ]
        }
    )

    trivy = FakeTrivy()
    cfg = ScanConfig(
        catalog_source=str(catalog_path),
        output_path=tmp_path / "out.json",
        stats_path=None,
        sbom_cache_dir=tmp_path / "sbom-cache",
        trivy_cache_dir=tmp_path / "trivy-cache",
        max_dockerhub_pulls=1,
        workers=2,
        skip_kev=True,
    )
    report = run_scan(cfg, http=fetcher, registry=FakeRegistry(), trivy=trivy)
    assert set(trivy.sbom_generations) == {"docker.io/db:1", "ghcr.io/nethserver/mix-app:1.0.0"}
    assert report["images"]["docker.io/redis:2"]["status"] == "pending"
    assert report["apps"][0]["status"] == "partial"


def test_is_rate_limit_error_detects_dockerhub_429_variants():
    assert is_rate_limit_error("TOOMANYREQUESTS: You have reached your pull rate limit.") is True
    assert is_rate_limit_error("GET https://registry-1.docker.io/v2/...: 429 Too Many Requests") is True
    assert is_rate_limit_error("Error: unauthenticated pull rate limit reached") is True
    assert is_rate_limit_error("MANIFEST_UNKNOWN: manifest unknown (404)") is False
    assert is_rate_limit_error("timed out after 600 seconds") is False


class RateLimitingTrivy(FakeTrivy):
    def generate_sbom(self, image_ref, output_path):
        self.sbom_generations.append(image_ref)
        if image_ref.startswith("docker.io/"):
            raise RuntimeError("TOOMANYREQUESTS: You have reached your unauthenticated pull rate limit.")
        super().generate_sbom(image_ref, output_path)


def test_run_scan_defers_remaining_dockerhub_images_as_pending_on_429(tmp_path):
    catalog_path = tmp_path / "catalog.json"
    catalog_path.write_text(
        json.dumps(
            {
                "generated_at": "2026-12-09T12:00:00+00:00",
                "forges": [{"id": "nethserver", "kind": "official", "url": "https://forge.test/ns8/updates/"}],
                "apps": [
                    {
                        "id": "mix",
                        "variants": [
                            {
                                "module_id": "mix",
                                "forges": ["nethserver"],
                                "kind": "official",
                                "developer": "NethServer",
                                "name": "Mix",
                                "stable": "1.0.0",
                                "testing": None,
                                "source": "ghcr.io/nethserver/mix",
                            }
                        ],
                    }
                ],
            }
        ),
        encoding="utf-8",
    )
    fetcher = FakeFetcher(
        {
            "https://forge.test/ns8/updates/repodata.json": [
                {
                    "id": "mix",
                    "versions": [
                        {
                            "tag": "1.0.0",
                            "labels": {
                                "org.nethserver.images": "docker.io/a:1 docker.io/b:2 docker.io/c:3 ghcr.io/nethserver/app:1.0.0"
                            },
                        }
                    ],
                }
            ]
        }
    )

    trivy = RateLimitingTrivy()
    cfg = ScanConfig(
        catalog_source=str(catalog_path),
        output_path=tmp_path / "out.json",
        stats_path=None,
        sbom_cache_dir=tmp_path / "sbom-cache",
        trivy_cache_dir=tmp_path / "trivy-cache",
        workers=1,
        skip_kev=True,
    )
    report = run_scan(cfg, http=fetcher, registry=FakeRegistry(), trivy=trivy)

    # First docker.io image tripped the 429 breaker -> b & c were NOT attempted and all 3 are marked pending (not error)
    assert trivy.sbom_generations.count("docker.io/a:1") == 1
    assert "docker.io/b:2" not in trivy.sbom_generations
    assert "docker.io/c:3" not in trivy.sbom_generations
    assert report["images"]["docker.io/a:1"]["status"] == "pending"
    assert report["images"]["docker.io/b:2"]["status"] == "pending"
    assert report["images"]["docker.io/c:3"]["status"] == "pending"
    # Non-docker.io image still succeeded!
    assert report["images"]["ghcr.io/nethserver/app:1.0.0"]["status"] == "scanned"
    assert report["summary"]["images_failed"] == 0
    assert report["summary"]["images_pending"] == 3
    assert report["summary"]["images_scanned"] == 1


