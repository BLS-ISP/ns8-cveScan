"""CLI orchestrator for crawling NethServer 8 apps and scanning container images with Trivy."""

from __future__ import annotations

import argparse
import logging
import sys
import tempfile
import threading
from concurrent.futures import ThreadPoolExecutor, as_completed
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

from scanner.cache import SbomCache
from scanner.catalog import (
    JsonFetcher,
    RequestsJsonFetcher,
    extract_app_targets,
    fetch_all_forges,
    load_catalog,
)
from scanner.config import DEFAULT_CATALOG_URL, DEFAULT_KEV_URL, SEVERITY_ORDER, SEVERITY_RANK, ScanConfig
from scanner.kev import fetch_kev_catalog
from scanner.registry import RegistryClient, parse_image_ref
from scanner.report import build_report, update_stats, write_report_bundle
from scanner.trivy import TrivyRunner, parse_trivy_report

log = logging.getLogger("ns8-cvecheck")

_RATE_LIMIT_MARKERS = (
    "toomanyrequests",
    "too many requests",
    "429",
    "pull rate limit",
    "rate limit",
)


def is_rate_limit_error(message: str | None) -> bool:
    """Return True if a registry/Trivy error string indicates an HTTP 429 / pull rate limit."""
    lower = (message or "").lower()
    return any(marker in lower for marker in _RATE_LIMIT_MARKERS)


def _status_image_record(
    ref: str,
    *,
    status: str,
    digest: str | None = None,
    error: str | None = None,
) -> dict[str, Any]:
    parsed = parse_image_ref(ref)
    counts = {sev: 0 for sev in SEVERITY_ORDER}
    counts.update({"total": 0, "fixable": 0, "kev": 0})
    return {
        "ref": ref,
        "registry": parsed.registry,
        "digest": digest,
        "status": status,
        "error": error,
        "os": None,
        "scanned_at": datetime.now(timezone.utc).isoformat(timespec="seconds"),
        "sbom_cached": False,
        "counts": counts,
        "vulnerabilities": [],
    }


def run_scan(
    config: ScanConfig,
    *,
    http: JsonFetcher | None = None,
    registry: Any | None = None,
    trivy: Any | None = None,
) -> dict[str, Any]:
    """Execute the full crawl -> digest -> SBOM cache -> offline Trivy scan -> report pipeline."""
    fetcher = http or RequestsJsonFetcher()
    reg_client = registry or RegistryClient(timeout=min(config.http_timeout, 20))
    own_trivy = trivy is None
    trivy_runner = trivy or TrivyRunner(
        trivy_cache_dir=config.trivy_cache_dir,
        mode=config.trivy_mode,
        docker_image=config.trivy_docker_image,
        timeout=config.trivy_timeout,
    )

    try:
        log.info("Loading NS8 app catalog from %s", config.catalog_source)
        catalog = load_catalog(config.catalog_source, http=fetcher, timeout=config.http_timeout)

        forge_results = fetch_all_forges(
            catalog.get("forges") or [],
            http=fetcher,
            forge_filter=config.forges,
            kind_filter=config.kinds,
            timeout=config.http_timeout,
        )
        repodata_by_forge = {fid: res.apps for fid, res in forge_results.items()}

        targets, unique_images = extract_app_targets(
            catalog,
            repodata_by_forge,
            forges=config.forges,
            kinds=config.kinds,
            include_testing=config.include_testing,
            include_module_image=config.include_module_image,
            limit_apps=config.limit_apps,
        )
        log.info(
            "Discovered %d app variants across %d forges (%d unique container images)",
            len(targets),
            len(forge_results),
            len(unique_images),
        )

        # Resolve remote OCI digests concurrently via HTTP HEAD (uses 0 Docker Hub pull quota).
        digests: dict[str, str | None] = {}
        if unique_images and not config.skip_digest_check:
            log.info("Resolving OCI digests for %d unique images...", len(unique_images))
            with ThreadPoolExecutor(max_workers=min(12, max(1, len(unique_images)))) as pool:
                future_map = {pool.submit(reg_client.resolve_digest, ref): ref for ref in unique_images}
                for fut in as_completed(future_map):
                    ref = future_map[fut]
                    try:
                        digests[ref] = fut.result()
                    except Exception as exc:
                        log.debug("Digest check error for %s: %s", ref, exc)
                        digests[ref] = None
        else:
            digests = {ref: None for ref in unique_images}

        sbom_cache = SbomCache(config.sbom_cache_dir)
        cached_entries: dict[str, tuple[dict[str, Any], bool]] = {}  # ref -> (cache_entry, was_cached)
        needs_pull: list[str] = []

        for ref in unique_images:
            hit = sbom_cache.get(ref=ref, digest=digests.get(ref), allow_ref_fallback=True)
            if hit is not None:
                cached_entries[ref] = (hit, True)
            else:
                needs_pull.append(ref)

        log.info("SBOM cache: %d hits, %d images need SBOM generation", len(cached_entries), len(needs_pull))

        # Apply optional pull budgets (total and/or Docker Hub specific) for rate-limit-safe CI warmup.
        to_pull: list[str] = []
        deferred: list[str] = []
        dockerhub_pulls = 0
        for ref in needs_pull:
            if config.max_new_pulls is not None and len(to_pull) >= config.max_new_pulls:
                deferred.append(ref)
                continue
            is_dockerhub = parse_image_ref(ref).registry == "docker.io"
            if is_dockerhub and config.max_dockerhub_pulls is not None and dockerhub_pulls >= config.max_dockerhub_pulls:
                deferred.append(ref)
                continue
            to_pull.append(ref)
            if is_dockerhub:
                dockerhub_pulls += 1

        if deferred:
            log.info(
                "Pull budget active: pulling %d images now (%d docker.io), deferring %d as pending",
                len(to_pull),
                dockerhub_pulls,
                len(deferred),
            )

        image_results: dict[str, dict[str, Any]] = {}
        for ref in deferred:
            image_results[ref] = _status_image_record(ref, status="pending", digest=digests.get(ref))

        # Generate missing SBOMs (with isolated layer cleanup and automatic Docker Hub 429 circuit breaker).
        if to_pull:
            dockerhub_rate_limited = threading.Event()

            def _pull_sbom(img_ref: str) -> tuple[str, dict[str, Any] | None, str | None, bool]:
                is_dockerhub = parse_image_ref(img_ref).registry == "docker.io"
                if is_dockerhub and dockerhub_rate_limited.is_set():
                    return img_ref, None, None, True

                with tempfile.TemporaryDirectory(prefix="ns8-sbom-gen-") as tmp_dir:
                    out_sbom = Path(tmp_dir) / "image.cdx.json"
                    try:
                        trivy_runner.generate_sbom(img_ref, out_sbom)
                        sbom_bytes = out_sbom.read_bytes()
                        entry = sbom_cache.put(
                            ref=img_ref,
                            digest=digests.get(img_ref),
                            sbom_bytes=sbom_bytes,
                        )
                        return img_ref, entry, None, False
                    except Exception as exc:
                        err_msg = str(exc)
                        if is_dockerhub and is_rate_limit_error(err_msg):
                            if not dockerhub_rate_limited.is_set():
                                dockerhub_rate_limited.set()
                                log.warning(
                                    "Docker Hub pull rate limit reached on %s — deferring remaining uncached docker.io images as pending for the next run.",
                                    img_ref,
                                )
                            return img_ref, None, None, True
                        log.warning("SBOM generation failed for %s: %s", img_ref, err_msg)
                        return img_ref, None, err_msg, False

            pull_workers = max(1, min(config.workers, len(to_pull)))
            done_pulls = 0
            rate_limited_count = 0
            with ThreadPoolExecutor(max_workers=pull_workers) as pool:
                futures = [pool.submit(_pull_sbom, ref) for ref in to_pull]
                for fut in as_completed(futures):
                    img_ref, entry, err, was_rate_limited = fut.result()
                    done_pulls += 1
                    if done_pulls % 10 == 0 or done_pulls == len(to_pull):
                        log.info("SBOM generation progress: %d/%d", done_pulls, len(to_pull))
                    if entry is not None:
                        cached_entries[img_ref] = (entry, False)
                    elif was_rate_limited:
                        rate_limited_count += 1
                        image_results[img_ref] = _status_image_record(
                            img_ref,
                            status="pending",
                            digest=digests.get(img_ref),
                        )
                    else:
                        image_results[img_ref] = _status_image_record(
                            img_ref,
                            status="error",
                            digest=digests.get(img_ref),
                            error=err or "SBOM generation failed",
                        )
            if rate_limited_count:
                log.info("Deferred %d docker.io images as pending due to Docker Hub rate limit", rate_limited_count)

        # Refresh Trivy vulnerability DB once, then scan ALL cached SBOMs offline in parallel.
        trivy_version: str | None = None
        db_updated_at: str | None = None
        if cached_entries:
            trivy_runner.download_db()
            trivy_version, db_updated_at = trivy_runner.version()
            log.info(
                "Scanning %d SBOMs offline with Trivy %s (DB: %s)...",
                len(cached_entries),
                trivy_version or "unknown",
                db_updated_at or "unknown",
            )

        cve_catalog: dict[str, dict[str, Any]] = {}

        if cached_entries:
            def _scan_one(item: tuple[str, tuple[dict[str, Any], bool]]) -> tuple[str, dict[str, Any], dict[str, dict[str, Any]]]:
                img_ref, (entry, was_cached) = item
                with tempfile.TemporaryDirectory(prefix="ns8-sbom-scan-") as tmp_dir:
                    sbom_file = Path(tmp_dir) / "input.cdx.json"
                    sbom_cache.write_uncompressed(entry, sbom_file)
                    try:
                        raw = trivy_runner.scan_sbom(sbom_file)
                        scan_rec, cves = parse_trivy_report(
                            image_ref=img_ref,
                            raw_report=raw,
                            digest=digests.get(img_ref) or entry.get("digest"),
                            sbom_cached=was_cached,
                        )
                        return img_ref, scan_rec, cves
                    except Exception as exc:
                        log.warning("SBOM vulnerability scan failed for %s: %s", img_ref, exc)
                        return (
                            img_ref,
                            _status_image_record(
                                img_ref,
                                status="error",
                                digest=digests.get(img_ref) or entry.get("digest"),
                                error=str(exc),
                            ),
                            {},
                        )

            scan_workers = max(1, min(config.workers, len(cached_entries)))
            with ThreadPoolExecutor(max_workers=scan_workers) as pool:
                for img_ref, scan_rec, cves in pool.map(_scan_one, list(cached_entries.items())):
                    image_results[img_ref] = scan_rec
                    for cve_id, meta in cves.items():
                        existing = cve_catalog.get(cve_id)
                        if existing is None:
                            cve_catalog[cve_id] = dict(meta)
                        else:
                            if SEVERITY_RANK.get(meta.get("severity", "UNKNOWN"), 99) < SEVERITY_RANK.get(existing.get("severity", "UNKNOWN"), 99):
                                existing["severity"] = meta["severity"]
                            if (meta.get("cvss_score") or 0) > (existing.get("cvss_score") or 0):
                                existing["cvss_score"] = meta["cvss_score"]
                                existing["cvss_vector"] = meta.get("cvss_vector")
                            for field in ("title", "description", "primary_url", "published_date", "last_modified_date"):
                                if not existing.get(field) and meta.get(field):
                                    existing[field] = meta[field]
                            if not existing.get("cwe_ids") and meta.get("cwe_ids"):
                                existing["cwe_ids"] = list(meta["cwe_ids"])
        else:
            try:
                trivy_version, db_updated_at = trivy_runner.version()
            except Exception:
                pass

        kev_map = {} if config.skip_kev else fetch_kev_catalog(url=config.kev_url, http=fetcher)

        report = build_report(
            catalog=catalog,
            catalog_url=config.catalog_source,
            forge_results=forge_results,
            targets=targets,
            image_results=image_results,
            cve_catalog=cve_catalog,
            kev_map=kev_map,
            trivy_version=trivy_version,
            db_updated_at=db_updated_at,
        )

        # Write lean index JSON, per-image detail JSONs, and full gzipped archive.
        written = write_report_bundle(
            config.output_path,
            report,
            details_subdir=config.details_subdir,
            write_full_gzip=config.write_full_gzip,
        )
        log.info("Wrote CVE report bundle: index=%s, details=%s", written["index"], written["details_dir"])

        if config.stats_path is not None:
            update_stats(config.stats_path, report)
            log.info("Updated historical stats in %s", config.stats_path)

        active_digests = {entry["digest"] for entry, _ in cached_entries.values() if entry.get("digest")}
        pruned = sbom_cache.prune(active_digests=active_digests, max_age_days=config.prune_cache_days)
        if pruned:
            log.info("Pruned %d stale SBOM cache entries", pruned)

        return report
    finally:
        if own_trivy:
            trivy_runner.close()


def _parse_csv_set(value: str | None) -> set[str] | None:
    if not value:
        return None
    items = {part.strip() for part in value.split(",") if part.strip()}
    return items or None


def build_arg_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="ns8-cvecheck",
        description="Crawl NethServer 8 app repositories and scan all container images for CVEs using Trivy + SBOM caching.",
    )
    parser.add_argument("--catalog", default=DEFAULT_CATALOG_URL, help="Catalog URL or local path to catalog.json")
    parser.add_argument("--output", type=Path, default=Path("docs/cve-report.json"), help="Output JSON report path")
    parser.add_argument("--stats", type=Path, default=Path("docs/stats.json"), help="Daily history stats JSON path (empty to disable)")
    parser.add_argument("--no-stats", action="store_true", help="Do not update docs/stats.json")
    parser.add_argument("--sbom-cache", type=Path, default=Path(".sbom-cache"), help="Directory for gzipped SBOM cache")
    parser.add_argument("--trivy-cache", type=Path, default=Path(".trivy-cache"), help="Directory for Trivy vulnerability DB cache")
    parser.add_argument("--trivy-mode", choices=["auto", "native", "docker"], default="auto", help="How to invoke Trivy")
    parser.add_argument("--trivy-docker-image", default="aquasec/trivy:latest", help="Docker image used when --trivy-mode=docker")
    parser.add_argument("--forges", help="Comma-separated forge IDs to include (default: all)")
    parser.add_argument("--kinds", help="Comma-separated forge kinds: official,nethforge,community (default: all)")
    parser.add_argument("--include-testing", action="store_true", help="Also scan testing versions newer than stable")
    parser.add_argument("--include-module-image", action="store_true", help="Also scan the NS8 module wrapper image (source:tag)")
    parser.add_argument("--limit-apps", type=int, default=None, help="Limit scan to first N app variants (for testing)")
    parser.add_argument("--max-new-pulls", type=int, default=None, help="Cap total uncached image pulls per run")
    parser.add_argument("--max-dockerhub-pulls", type=int, default=None, help="Cap uncached docker.io pulls per run (rate-limit protection)")
    parser.add_argument("--workers", type=int, default=4, help="Parallel workers for SBOM generation and scanning")
    parser.add_argument("--trivy-timeout", type=int, default=600, help="Timeout in seconds per Trivy command (default: 600)")
    parser.add_argument("--skip-digest-check", action="store_true", help="Skip OCI HEAD digest resolution")
    parser.add_argument("--skip-kev", action="store_true", help="Skip CISA KEV catalog enrichment")
    parser.add_argument("--kev-url", default=DEFAULT_KEV_URL, help="CISA KEV JSON feed URL")
    parser.add_argument("--prune-cache-days", type=int, default=30, help="Delete unused SBOM cache files older than N days")
    parser.add_argument("--verbose", action="store_true", help="Enable debug logging")
    return parser


def main(argv: list[str] | None = None) -> int:
    args = build_arg_parser().parse_args(argv)
    logging.basicConfig(
        level=logging.DEBUG if args.verbose else logging.INFO,
        format="%(asctime)s %(levelname)s %(message)s",
        datefmt="%H:%M:%S",
    )

    config = ScanConfig(
        catalog_source=args.catalog,
        output_path=args.output,
        stats_path=None if args.no_stats else args.stats,
        sbom_cache_dir=args.sbom_cache,
        trivy_cache_dir=args.trivy_cache,
        trivy_mode=args.trivy_mode,
        trivy_docker_image=args.trivy_docker_image,
        forges=_parse_csv_set(args.forges),
        kinds=_parse_csv_set(args.kinds),
        include_testing=args.include_testing,
        include_module_image=args.include_module_image,
        limit_apps=args.limit_apps,
        max_new_pulls=args.max_new_pulls,
        max_dockerhub_pulls=args.max_dockerhub_pulls,
        workers=max(1, args.workers),
        trivy_timeout=max(30, args.trivy_timeout),
        skip_digest_check=args.skip_digest_check,
        skip_kev=args.skip_kev,
        kev_url=args.kev_url,
        prune_cache_days=args.prune_cache_days,
    )

    report = run_scan(config)
    s = report["summary"]
    log.info(
        "Done: %d variants (%d clean, %d with CRITICAL, %d with HIGH, %d with KEV) | %d/%d images scanned (%d pending, %d failed) | %d unique CVEs",
        s["variants_total"],
        s["apps_clean"],
        s["apps_with_critical"],
        s["apps_with_high"],
        s["apps_with_kev"],
        s["images_scanned"],
        s["images_total"],
        s["images_pending"],
        s["images_failed"],
        s["unique_cves"],
    )
    return 0


if __name__ == "__main__":
    sys.exit(main())
