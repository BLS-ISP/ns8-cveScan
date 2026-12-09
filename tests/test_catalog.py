"""Unit tests for scanner.catalog."""

import json
import pytest

from scanner.catalog import (
    CatalogError,
    extract_app_targets,
    fetch_forge_repodata,
    normalize_image_ref,
    select_versions,
)


def test_normalize_image_ref_cleans_whitespace_and_preserves_registry():
    assert normalize_image_ref("  ghcr.io/nethserver/nextcloud-app:1.7.10 \n") == "ghcr.io/nethserver/nextcloud-app:1.7.10"
    assert normalize_image_ref("docker.io/redis:7.4.5-alpine") == "docker.io/redis:7.4.5-alpine"
    assert normalize_image_ref("") is None
    assert normalize_image_ref("   ") is None


def test_select_versions_stable_only_vs_include_testing():
    variant = {"stable": "1.7.10", "testing": "1.8.0-testing.1"}
    assert select_versions(variant, include_testing=False) == [("1.7.10", "stable")]
    assert select_versions(variant, include_testing=True) == [
        ("1.7.10", "stable"),
        ("1.8.0-testing.1", "testing"),
    ]


def test_select_versions_falls_back_to_testing_when_no_stable():
    variant = {"stable": None, "testing": "0.1.0-testing.2"}
    assert select_versions(variant, include_testing=False) == [("0.1.0-testing.2", "testing")]
    assert select_versions(variant, include_testing=True) == [("0.1.0-testing.2", "testing")]


def test_select_versions_returns_empty_when_no_versions():
    assert select_versions({"stable": None, "testing": None}, include_testing=True) == []


class FakeHttp:
    def __init__(self, responses):
        self.responses = responses
        self.requested = []

    def get_json(self, url, timeout=30):
        self.requested.append(url)
        outcome = self.responses.get(url)
        if isinstance(outcome, Exception):
            raise outcome
        if outcome is None:
            raise RuntimeError(f"404 {url}")
        return outcome


def test_fetch_forge_repodata_uses_alt_url_fallback_on_primary_failure():
    forge = {
        "id": "geniusdynamics",
        "name": "geniusdynamics/ns8-genforge",
        "kind": "community",
        "url": "https://forge.genius.ke/ns8/updates/",
        "alt_url": "https://raw.githubusercontent.com/geniusdynamics/ns8-genforge/repomd/ns8/updates/",
    }
    sample_repodata = [{"id": "demo", "versions": []}]
    http = FakeHttp(
        {
            "https://forge.genius.ke/ns8/updates/repodata.json": RuntimeError("503 Service Unavailable"),
            "https://raw.githubusercontent.com/geniusdynamics/ns8-genforge/repomd/ns8/updates/repodata.json": sample_repodata,
        }
    )

    result = fetch_forge_repodata(forge, http)
    assert result.status == "fallback"
    assert result.apps == sample_repodata
    assert result.used_url.endswith("raw.githubusercontent.com/geniusdynamics/ns8-genforge/repomd/ns8/updates/repodata.json")


def test_fetch_forge_repodata_records_error_when_all_urls_fail():
    forge = {
        "id": "broken",
        "name": "broken/forge",
        "kind": "community",
        "url": "https://broken.example/ns8/updates/",
        "alt_url": None,
    }
    http = FakeHttp({"https://broken.example/ns8/updates/repodata.json": RuntimeError("timeout")})

    result = fetch_forge_repodata(forge, http)
    assert result.status == "error"
    assert result.apps == []
    assert "timeout" in result.error


def test_extract_app_targets_reads_full_images_from_repodata_and_deduplicates():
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
        "apps": [
            {
                "id": "nextcloud",
                "official": True,
                "categories": ["collaboration"],
                "variants": [
                    {
                        "module_id": "nextcloud",
                        "forges": ["nethserver"],
                        "kind": "official",
                        "developer": "NethServer",
                        "name": "Nextcloud",
                        "description": {"en": "Cloud storage"},
                        "categories": ["collaboration"],
                        "code_url": "https://github.com/NethServer/ns8-nextcloud",
                        "source": "ghcr.io/nethserver/nextcloud",
                        "stable": "1.7.10",
                        "testing": "1.8.0-testing.1",
                        "released_at": "2026-11-25T13:40:21Z",
                        "archived": False,
                        "tech": {
                            "rootfull": False,
                            "images": ["redis:7.4.5-alpine", "nethserver/nextcloud-app:1.7.10"],
                        },
                    }
                ],
            }
        ],
    }

    repodata_by_forge = {
        "nethserver": [
            {
                "id": "nextcloud",
                "source": "ghcr.io/nethserver/nextcloud",
                "versions": [
                    {
                        "tag": "1.8.0-testing.1",
                        "testing": True,
                        "labels": {
                            "org.nethserver.images": "docker.io/redis:7.4.5-alpine ghcr.io/nethserver/nextcloud-app:1.8.0-testing.1"
                        },
                    },
                    {
                        "tag": "1.7.10",
                        "testing": False,
                        "labels": {
                            "org.nethserver.images": "docker.io/redis:7.4.5-alpine docker.io/redis:7.4.5-alpine ghcr.io/nethserver/nextcloud-app:1.7.10"
                        },
                    },
                ],
            }
        ]
    }

    targets, unique_images = extract_app_targets(
        catalog,
        repodata_by_forge,
        include_testing=True,
    )

    assert len(targets) == 1
    t = targets[0]
    assert t.module_id == "nextcloud"
    assert t.scanned_version == "1.7.10"
    assert t.images == [
        "docker.io/redis:7.4.5-alpine",
        "ghcr.io/nethserver/nextcloud-app:1.7.10",
    ]
    assert len(t.versions_scanned) == 2
    assert t.versions_scanned[1]["tag"] == "1.8.0-testing.1"
    assert unique_images == [
        "docker.io/redis:7.4.5-alpine",
        "ghcr.io/nethserver/nextcloud-app:1.7.10",
        "ghcr.io/nethserver/nextcloud-app:1.8.0-testing.1",
    ]


def test_extract_app_targets_filters_by_kind_and_forge_and_limit():
    catalog = {
        "forges": [
            {"id": "nethserver", "kind": "official", "url": "https://a/"},
            {"id": "stephdl", "kind": "community", "url": "https://b/"},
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
                        "name": "App1",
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
                        "forges": ["stephdl"],
                        "kind": "community",
                        "developer": "stephdl",
                        "name": "App2",
                        "stable": "2.0.0",
                        "testing": None,
                        "source": "ghcr.io/stephdl/app2",
                    }
                ],
            },
        ],
    }
    repodata = {
        "nethserver": [{"id": "app1", "versions": [{"tag": "1.0.0", "labels": {"org.nethserver.images": "docker.io/nginx:1.27"}}]}],
        "stephdl": [{"id": "app2", "versions": [{"tag": "2.0.0", "labels": {"org.nethserver.images": "docker.io/php:8.3"}}]}],
    }

    targets, images = extract_app_targets(catalog, repodata, kinds={"official"})
    assert [t.module_id for t in targets] == ["app1"]
    assert images == ["docker.io/nginx:1.27"]

    targets2, _ = extract_app_targets(catalog, repodata, forges={"stephdl"})
    assert [t.module_id for t in targets2] == ["app2"]

    targets3, _ = extract_app_targets(catalog, repodata, limit_apps=1)
    assert len(targets3) == 1
