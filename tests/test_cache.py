"""Unit tests for scanner.cache."""

import json
from datetime import datetime, timedelta, timezone

from scanner.cache import SbomCache


def test_sbom_cache_put_and_get_by_digest_and_ref(tmp_path):
    cache = SbomCache(tmp_path / "sboms")
    sbom_payload = json.dumps({"bomFormat": "CycloneDX", "components": [{"name": "openssl"}]}).encode("utf-8")

    entry = cache.put(
        ref="docker.io/redis:7.4.5-alpine",
        digest="sha256:abc123def456",
        sbom_bytes=sbom_payload,
        os_info="alpine 3.21.3",
    )
    assert entry["digest"] == "sha256:abc123def456"
    assert (tmp_path / "sboms" / entry["sbom_file"]).exists()

    # Reload from disk to verify persistence
    reloaded = SbomCache(tmp_path / "sboms")
    hit = reloaded.get(ref="docker.io/redis:7.4.5-alpine", digest="sha256:abc123def456")
    assert hit is not None
    assert reloaded.read_sbom_bytes(hit) == sbom_payload

    # Same digest under another tag still hits!
    hit_alias = reloaded.get(ref="docker.io/library/redis:7.4.5-alpine", digest="sha256:abc123def456")
    assert hit_alias is not None
    assert hit_alias["sbom_file"] == entry["sbom_file"]


def test_sbom_cache_ref_fallback_only_when_digest_unknown(tmp_path):
    cache = SbomCache(tmp_path / "sboms")
    cache.put(
        ref="docker.io/redis:7.4.5-alpine",
        digest="sha256:old111",
        sbom_bytes=b'{"bomFormat":"CycloneDX"}',
    )

    # New digest MUST miss (image was updated!)
    assert cache.get(ref="docker.io/redis:7.4.5-alpine", digest="sha256:new222") is None

    # Unknown digest (e.g. offline registry) can hit pinned tag via ref fallback
    hit = cache.get(ref="docker.io/redis:7.4.5-alpine", digest=None, allow_ref_fallback=True)
    assert hit is not None

    # Mutable :latest tag must NOT use ref fallback when digest is unknown
    cache.put(ref="docker.io/foo/bar:latest", digest="sha256:lat111", sbom_bytes=b'{"bomFormat":"CycloneDX"}')
    assert cache.get(ref="docker.io/foo/bar:latest", digest=None, allow_ref_fallback=True) is None


def test_sbom_cache_prune_removes_stale_unreferenced_sboms(tmp_path):
    cache = SbomCache(tmp_path / "sboms")
    old_ts = (datetime.now(timezone.utc) - timedelta(days=45)).isoformat(timespec="seconds")
    now_ts = datetime.now(timezone.utc).isoformat(timespec="seconds")

    old_entry = cache.put(ref="docker.io/old:1.0", digest="sha256:old", sbom_bytes=b"{}", now=old_ts)
    fresh_entry = cache.put(ref="docker.io/fresh:1.0", digest="sha256:fresh", sbom_bytes=b"{}", now=now_ts)

    removed = cache.prune(active_digests={"sha256:fresh"}, max_age_days=30)
    assert removed == 1
    assert not (tmp_path / "sboms" / old_entry["sbom_file"]).exists()
    assert (tmp_path / "sboms" / fresh_entry["sbom_file"]).exists()
