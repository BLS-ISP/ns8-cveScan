"""Compressed CycloneDX SBOM cache keyed by OCI image digest."""

from __future__ import annotations

import gzip
import hashlib
import json
import threading
from datetime import datetime, timedelta, timezone
from pathlib import Path
from typing import Any

from scanner.registry import parse_image_ref


def _utc_now_iso() -> str:
    return datetime.now(timezone.utc).isoformat(timespec="seconds")


def _safe_filename(digest: str) -> str:
    clean = digest.replace(":", "_")
    if len(clean) > 80 or not all(c.isalnum() or c in "_-" for c in clean):
        clean = hashlib.sha256(digest.encode("utf-8")).hexdigest()
    return f"{clean}.cdx.json.gz"


class SbomCache:
    """Thread-safe gzipped SBOM cache persisted on disk with an index.json manifest."""

    def __init__(self, cache_dir: Path) -> None:
        self.cache_dir = Path(cache_dir)
        self.cache_dir.mkdir(parents=True, exist_ok=True)
        self.index_path = self.cache_dir / "index.json"
        self._lock = threading.Lock()
        self._index = self._load_index()

    def _load_index(self) -> dict[str, Any]:
        if self.index_path.exists():
            try:
                data = json.loads(self.index_path.read_text(encoding="utf-8"))
                if isinstance(data, dict) and "by_digest" in data and "by_ref" in data:
                    return data
            except Exception:
                pass
        return {"version": 1, "by_digest": {}, "by_ref": {}}

    def _save_index_locked(self) -> None:
        tmp = self.index_path.with_suffix(".json.tmp")
        tmp.write_text(json.dumps(self._index, indent=1, sort_keys=True) + "\n", encoding="utf-8")
        tmp.replace(self.index_path)

    def get(
        self,
        *,
        ref: str,
        digest: str | None,
        allow_ref_fallback: bool = True,
    ) -> dict[str, Any] | None:
        """Look up a cached SBOM entry by exact digest (or pinned ref fallback when digest is None)."""
        with self._lock:
            entry: dict[str, Any] | None = None
            if digest:
                entry = self._index["by_digest"].get(digest)
            elif allow_ref_fallback:
                parsed = parse_image_ref(ref)
                if not parsed.is_mutable_tag:
                    ref_rec = self._index["by_ref"].get(ref)
                    if ref_rec:
                        entry = self._index["by_digest"].get(ref_rec["digest"])

            if not entry:
                return None

            sbom_path = self.cache_dir / entry["sbom_file"]
            if not sbom_path.exists():
                return None

            entry["last_seen_at"] = _utc_now_iso()
            self._save_index_locked()
            return dict(entry)

    def put(
        self,
        *,
        ref: str,
        digest: str | None,
        sbom_bytes: bytes,
        os_info: str | None = None,
        now: str | None = None,
    ) -> dict[str, Any]:
        """Store a CycloneDX SBOM compressed with gzip and update index.json."""
        timestamp = now or _utc_now_iso()
        effective_digest = digest or f"ref:{hashlib.sha256(ref.encode('utf-8')).hexdigest()}"
        sbom_file = _safe_filename(effective_digest)
        sbom_path = self.cache_dir / sbom_file

        with self._lock:
            tmp_gz = sbom_path.with_suffix(".gz.tmp")
            with gzip.open(tmp_gz, "wb", compresslevel=6) as fh:
                fh.write(sbom_bytes)
            tmp_gz.replace(sbom_path)

            entry = {
                "digest": effective_digest,
                "ref": ref,
                "sbom_file": sbom_file,
                "os": os_info,
                "created_at": timestamp,
                "last_seen_at": timestamp,
            }
            self._index["by_digest"][effective_digest] = entry
            self._index["by_ref"][ref] = {
                "digest": effective_digest,
                "sbom_file": sbom_file,
                "updated_at": timestamp,
            }
            self._save_index_locked()
            return dict(entry)

    def read_sbom_bytes(self, entry: dict[str, Any]) -> bytes:
        """Decompress and return raw CycloneDX JSON bytes for a cached entry."""
        sbom_path = self.cache_dir / entry["sbom_file"]
        with gzip.open(sbom_path, "rb") as fh:
            return fh.read()

    def write_uncompressed(self, entry: dict[str, Any], dest_path: Path) -> Path:
        """Decompress a cached SBOM to a temporary .cdx.json file for Trivy scanning."""
        dest_path.write_bytes(self.read_sbom_bytes(entry))
        return dest_path

    def prune(self, active_digests: set[str], max_age_days: int = 30) -> int:
        """Remove SBOM files that are neither active nor seen within max_age_days."""
        cutoff = datetime.now(timezone.utc) - timedelta(days=max_age_days)
        removed = 0

        with self._lock:
            to_delete: list[str] = []
            for digest, entry in self._index["by_digest"].items():
                if digest in active_digests:
                    continue
                last_seen_raw = entry.get("last_seen_at") or entry.get("created_at")
                try:
                    last_seen = datetime.fromisoformat(last_seen_raw)
                    if last_seen.tzinfo is None:
                        last_seen = last_seen.replace(tzinfo=timezone.utc)
                except Exception:
                    last_seen = datetime.min.replace(tzinfo=timezone.utc)
                if last_seen < cutoff:
                    to_delete.append(digest)

            for digest in to_delete:
                entry = self._index["by_digest"].pop(digest, None)
                if entry:
                    fp = self.cache_dir / entry["sbom_file"]
                    if fp.exists():
                        fp.unlink()
                    removed += 1

            # Drop orphaned by_ref pointers
            valid_digests = set(self._index["by_digest"].keys())
            self._index["by_ref"] = {
                ref: rec for ref, rec in self._index["by_ref"].items() if rec.get("digest") in valid_digests
            }

            if removed:
                self._save_index_locked()

        return removed
