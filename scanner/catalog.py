"""Crawls NethServer 8 catalog.json and each forge's repodata.json to discover container images."""

from __future__ import annotations

import json
import logging
from concurrent.futures import ThreadPoolExecutor
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any, Protocol

import requests
from requests.adapters import HTTPAdapter

from scanner.config import DEFAULT_CATALOG_URL, DEFAULT_USER_AGENT

log = logging.getLogger(__name__)


class CatalogError(RuntimeError):
    """Raised when the root NS8 app catalog cannot be loaded."""


class JsonFetcher(Protocol):
    """Minimal HTTP JSON client protocol for testability."""

    def get_json(self, url: str, timeout: int = 30) -> Any: ...


class RequestsJsonFetcher:
    """Default requests-based JSON fetcher with retries and custom User-Agent."""

    def __init__(self, user_agent: str = DEFAULT_USER_AGENT) -> None:
        self._session = requests.Session()
        adapter = HTTPAdapter(pool_connections=24, pool_maxsize=24)
        self._session.mount("https://", adapter)
        self._session.mount("http://", adapter)
        self._session.headers.update({"User-Agent": user_agent, "Accept": "application/json"})

    def get_json(self, url: str, timeout: int = 30) -> Any:
        resp = self._session.get(url, timeout=timeout)
        resp.raise_for_status()
        return resp.json()


@dataclass
class ForgeFetchResult:
    """Outcome of loading a single forge's repodata.json."""

    forge_id: str
    status: str  # "ok" | "fallback" | "error"
    apps: list[dict[str, Any]] = field(default_factory=list)
    used_url: str | None = None
    error: str | None = None


@dataclass
class AppScanTarget:
    """One NS8 app variant with the exact OCI images to scan."""

    app_id: str
    module_id: str
    name: str
    developer: str
    kind: str
    forges: list[str]
    categories: list[str]
    description: dict[str, str]
    code_url: str | None
    source: str | None
    logo: str | None
    stable: str | None
    testing: str | None
    scanned_version: str | None
    released_at: str | None
    archived: bool
    rootfull: bool
    stars: int | None
    images: list[str]
    versions_scanned: list[dict[str, Any]]


def normalize_image_ref(raw: str | None) -> str | None:
    """Clean whitespace from an OCI image reference."""
    if not raw:
        return None
    cleaned = raw.strip()
    return cleaned or None


def select_versions(variant: dict[str, Any], include_testing: bool = False) -> list[tuple[str, str]]:
    """Return ordered list of (tag, channel) pairs to scan for a catalog variant."""
    stable = variant.get("stable")
    testing = variant.get("testing")
    selected: list[tuple[str, str]] = []
    if stable:
        selected.append((stable, "stable"))
        if include_testing and testing and testing != stable:
            selected.append((testing, "testing"))
    elif testing:
        selected.append((testing, "testing"))
    return selected


def load_catalog(source: str = DEFAULT_CATALOG_URL, http: JsonFetcher | None = None, timeout: int = 30) -> dict[str, Any]:
    """Load catalog.json from a URL or a local file path."""
    path = Path(source)
    if path.exists() and path.is_file():
        try:
            data = json.loads(path.read_text(encoding="utf-8"))
        except Exception as exc:
            raise CatalogError(f"Failed to read local catalog {path}: {exc}") from exc
    else:
        fetcher = http or RequestsJsonFetcher()
        try:
            data = fetcher.get_json(source, timeout=timeout)
        except Exception as exc:
            raise CatalogError(f"Failed to fetch catalog from {source}: {exc}") from exc

    if not isinstance(data, dict) or "forges" not in data or "apps" not in data:
        raise CatalogError(f"Invalid catalog format from {source}: missing 'forges' or 'apps'")
    return data


def fetch_forge_repodata(
    forge: dict[str, Any],
    http: JsonFetcher,
    timeout: int = 30,
) -> ForgeFetchResult:
    """Fetch a forge's repodata.json, falling back to alt_url if the primary URL fails."""
    forge_id = str(forge["id"])
    candidates: list[tuple[str, str]] = []
    primary = forge.get("url")
    alt = forge.get("alt_url")
    if primary:
        candidates.append(("ok", f"{primary.rstrip('/')}/repodata.json"))
    if alt:
        candidates.append(("fallback", f"{alt.rstrip('/')}/repodata.json"))

    last_error: str | None = None
    for status_label, url in candidates:
        try:
            data = http.get_json(url, timeout=timeout)
            if not isinstance(data, list):
                raise ValueError("repodata.json root is not a JSON list")
            return ForgeFetchResult(forge_id=forge_id, status=status_label, apps=data, used_url=url)
        except Exception as exc:
            last_error = f"{url}: {exc}"
            log.warning("Forge %s failed on %s: %s", forge_id, url, exc)

    return ForgeFetchResult(
        forge_id=forge_id,
        status="error",
        apps=[],
        used_url=None,
        error=last_error or "No repodata URL configured",
    )


def fetch_all_forges(
    forges: list[dict[str, Any]],
    http: JsonFetcher | None = None,
    *,
    forge_filter: set[str] | None = None,
    kind_filter: set[str] | None = None,
    timeout: int = 30,
    max_workers: int = 8,
) -> dict[str, ForgeFetchResult]:
    """Concurrently fetch repodata.json for all selected forges."""
    fetcher = http or RequestsJsonFetcher()
    selected = []
    for f in forges:
        if forge_filter and f["id"].lower() not in {x.lower() for x in forge_filter}:
            continue
        if kind_filter and f.get("kind", "").lower() not in {x.lower() for x in kind_filter}:
            continue
        selected.append(f)

    if not selected:
        return {}

    results: dict[str, ForgeFetchResult] = {}
    worker_count = min(max_workers, len(selected))
    with ThreadPoolExecutor(max_workers=worker_count) as pool:
        for res in pool.map(lambda f: fetch_forge_repodata(f, fetcher, timeout=timeout), selected):
            results[res.forge_id] = res
    return results


def _find_repodata_app(
    variant: dict[str, Any],
    repodata_by_forge: dict[str, list[dict[str, Any]]],
) -> dict[str, Any] | None:
    """Find the best matching repodata.json entry for a catalog variant."""
    module_id = variant.get("module_id")
    source = (variant.get("source") or "").strip().lower()
    code_url = (variant.get("code_url") or "").strip().lower().rstrip("/")

    for forge_id in variant.get("forges") or []:
        apps = repodata_by_forge.get(forge_id) or []
        matches = [a for a in apps if a.get("id") == module_id]
        if not matches:
            continue
        if len(matches) == 1:
            return matches[0]
        for cand in matches:
            if source and (cand.get("source") or "").strip().lower() == source:
                return cand
            cand_code = ((cand.get("docs") or {}).get("code_url") or "").strip().lower().rstrip("/")
            if code_url and cand_code == code_url:
                return cand
        return matches[0]
    return None


def _extract_images_for_tag(
    repodata_app: dict[str, Any] | None,
    tag: str,
    *,
    source: str | None = None,
    include_module_image: bool = False,
) -> list[str]:
    """Extract deduplicated OCI image references for a specific module tag."""
    images: list[str] = []
    seen: set[str] = set()

    if repodata_app:
        for ver in repodata_app.get("versions") or []:
            if ver.get("tag") == tag:
                labels = ver.get("labels") or {}
                raw_imgs = (labels.get("org.nethserver.images") or "").split()
                for raw in raw_imgs:
                    ref = normalize_image_ref(raw)
                    if ref and ref not in seen:
                        seen.add(ref)
                        images.append(ref)
                break

    if include_module_image and source and tag:
        mod_ref = normalize_image_ref(f"{source}:{tag}")
        if mod_ref and mod_ref not in seen:
            seen.add(mod_ref)
            images.append(mod_ref)

    return images


def extract_app_targets(
    catalog: dict[str, Any],
    repodata_by_forge: dict[str, list[dict[str, Any]]],
    *,
    forges: set[str] | None = None,
    kinds: set[str] | None = None,
    include_testing: bool = False,
    include_module_image: bool = False,
    limit_apps: int | None = None,
) -> tuple[list[AppScanTarget], list[str]]:
    """Resolve all app scan targets and the deduplicated list of full OCI image references."""
    forge_filter = {f.lower() for f in forges} if forges else None
    kind_filter = {k.lower() for k in kinds} if kinds else None

    targets: list[AppScanTarget] = []
    unique_images: list[str] = []
    seen_images: set[str] = set()

    for app in catalog.get("apps") or []:
        app_id = app.get("id") or ""
        for variant in app.get("variants") or []:
            variant_forges = variant.get("forges") or []
            variant_kind = variant.get("kind") or "community"

            if forge_filter and not any(f.lower() in forge_filter for f in variant_forges):
                continue
            if kind_filter and variant_kind.lower() not in kind_filter:
                continue

            selected = select_versions(variant, include_testing=include_testing)
            repodata_app = _find_repodata_app(variant, repodata_by_forge)
            source = variant.get("source") or (repodata_app.get("source") if repodata_app else None)

            versions_scanned: list[dict[str, Any]] = []
            for tag, channel in selected:
                tag_images = _extract_images_for_tag(
                    repodata_app,
                    tag,
                    source=source,
                    include_module_image=include_module_image,
                )
                for img in tag_images:
                    if img not in seen_images:
                        seen_images.add(img)
                        unique_images.append(img)
                versions_scanned.append({"tag": tag, "channel": channel, "images": tag_images})

            primary_version = versions_scanned[0] if versions_scanned else None
            tech = variant.get("tech") or {}

            targets.append(
                AppScanTarget(
                    app_id=app_id or variant.get("module_id", ""),
                    module_id=variant.get("module_id") or app_id,
                    name=variant.get("name") or variant.get("module_id") or app_id,
                    developer=variant.get("developer") or (variant_forges[0] if variant_forges else "unknown"),
                    kind=variant_kind,
                    forges=list(variant_forges),
                    categories=list(variant.get("categories") or []),
                    description=dict(variant.get("description") or {}),
                    code_url=variant.get("code_url"),
                    source=source,
                    logo=variant.get("logo"),
                    stable=variant.get("stable"),
                    testing=variant.get("testing"),
                    scanned_version=primary_version["tag"] if primary_version else None,
                    released_at=variant.get("released_at"),
                    archived=bool(variant.get("archived")),
                    rootfull=bool(tech.get("rootfull")),
                    stars=variant.get("stars"),
                    images=list(primary_version["images"]) if primary_version else [],
                    versions_scanned=versions_scanned,
                )
            )

            if limit_apps is not None and len(targets) >= limit_apps:
                return targets, unique_images

    return targets, unique_images
