"""Aggregates image-level CVE results into machine-readable JSON reports and daily history."""

from __future__ import annotations

import copy
import gzip
import hashlib
import json
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

from scanner.catalog import AppScanTarget, ForgeFetchResult
from scanner.config import REPORT_SCHEMA_VERSION, SEVERITY_ORDER


def _empty_counts() -> dict[str, int]:
    counts = {sev: 0 for sev in SEVERITY_ORDER}
    counts["total"] = 0
    counts["unique_cves"] = 0
    counts["fixable"] = 0
    counts["kev"] = 0
    return counts


def _max_severity(counts: dict[str, int]) -> str:
    for sev in SEVERITY_ORDER:
        if counts.get(sev, 0) > 0:
            return sev
    return "NONE"


def image_detail_relpath(image_ref: str, details_subdir: str = "details") -> str:
    """Deterministic relative path for an image's lazy-loaded per-package vulnerability JSON."""
    digest12 = hashlib.sha256(image_ref.encode("utf-8")).hexdigest()[:16]
    return f"{details_subdir.strip('/')}/{digest12}.json"


def _aggregate_image_list(
    image_refs: list[str],
    images_map: dict[str, dict[str, Any]],
) -> tuple[str, dict[str, int], float | None, list[str], list[str]]:
    """Aggregate status, counts, max CVSS, unique CVE IDs, and KEV CVE IDs across a list of images."""
    if not image_refs:
        return "no_images", _empty_counts(), None, [], []

    counts = _empty_counts()
    unique_cves: set[str] = set()
    kev_cves: set[str] = set()
    max_cvss: float | None = None

    statuses: list[str] = []
    for ref in image_refs:
        img = images_map.get(ref)
        if not img:
            statuses.append("pending")
            continue
        statuses.append(img["status"])
        if img["status"] != "scanned":
            continue
        for v in img.get("vulnerabilities") or []:
            sev = v.get("severity", "UNKNOWN")
            if sev in counts:
                counts[sev] += 1
            counts["total"] += 1
            if v.get("fixable"):
                counts["fixable"] += 1
            cve_id = v["cve_id"]
            unique_cves.add(cve_id)
            if v.get("kev"):
                kev_cves.add(cve_id)
            score = v.get("cvss_score")
            if score is not None and (max_cvss is None or score > max_cvss):
                max_cvss = score

    counts["unique_cves"] = len(unique_cves)
    counts["kev"] = len(kev_cves)

    if all(s == "scanned" for s in statuses):
        agg_status = "scanned"
    elif all(s == "error" for s in statuses):
        agg_status = "error"
    elif any(s == "scanned" for s in statuses):
        agg_status = "partial"
    elif any(s == "pending" for s in statuses):
        agg_status = "pending"
    else:
        agg_status = "error"

    return agg_status, counts, max_cvss, sorted(unique_cves), sorted(kev_cves)


def build_report(
    *,
    catalog: dict[str, Any],
    catalog_url: str,
    forge_results: dict[str, ForgeFetchResult],
    targets: list[AppScanTarget],
    image_results: dict[str, dict[str, Any]],
    cve_catalog: dict[str, dict[str, Any]],
    kev_map: dict[str, dict[str, Any]] | None = None,
    trivy_version: str | None = None,
    db_updated_at: str | None = None,
    generated_at: str | None = None,
    details_subdir: str = "details",
) -> dict[str, Any]:
    """Build the full normalized CVE report combining catalog metadata, image findings, and KEV data."""
    timestamp = generated_at or datetime.now(timezone.utc).isoformat(timespec="seconds")
    kev_lookup = kev_map or {}

    enriched_cves: dict[str, dict[str, Any]] = {}
    for cve_id, meta in sorted(cve_catalog.items()):
        rec = dict(meta)
        kev_info = kev_lookup.get(cve_id.upper())
        rec["kev"] = kev_info is not None
        if kev_info:
            rec["kev_date_added"] = kev_info.get("date_added")
            rec["kev_due_date"] = kev_info.get("due_date")
            rec["kev_ransomware"] = kev_info.get("ransomware_use")
        enriched_cves[cve_id] = rec

    enriched_images: dict[str, dict[str, Any]] = {}
    for ref, raw_img in sorted(image_results.items()):
        img = copy.deepcopy(raw_img)
        kev_hits: set[str] = set()
        pkgs: set[str] = set()
        cids: set[str] = set()
        for v in img.get("vulnerabilities") or []:
            is_kev = v["cve_id"].upper() in kev_lookup
            v["kev"] = is_kev
            cids.add(v["cve_id"])
            if v.get("pkg_name"):
                pkgs.add(v["pkg_name"])
            if is_kev:
                kev_hits.add(v["cve_id"])
        if "counts" in img:
            img["counts"]["kev"] = len(kev_hits)
        img["packages"] = sorted(pkgs)
        img["cve_ids"] = sorted(cids)
        img["detail_file"] = image_detail_relpath(ref, details_subdir=details_subdir)
        enriched_images[ref] = img

    apps_out: list[dict[str, Any]] = []
    for target in targets:
        primary_status, primary_counts, primary_cvss, primary_cves, primary_kevs = _aggregate_image_list(
            target.images, enriched_images
        )

        versions_out: list[dict[str, Any]] = []
        for ver in target.versions_scanned:
            v_status, v_counts, v_cvss, _, v_kevs = _aggregate_image_list(ver["images"], enriched_images)
            versions_out.append(
                {
                    "tag": ver["tag"],
                    "channel": ver["channel"],
                    "status": v_status,
                    "images": ver["images"],
                    "counts": v_counts,
                    "max_cvss": v_cvss,
                    "max_severity": _max_severity(v_counts),
                    "kev_cve_ids": v_kevs,
                }
            )

        apps_out.append(
            {
                "id": target.app_id,
                "module_id": target.module_id,
                "name": target.name,
                "developer": target.developer,
                "kind": target.kind,
                "forges": target.forges,
                "categories": target.categories,
                "description": target.description,
                "code_url": target.code_url,
                "source": target.source,
                "logo": target.logo,
                "stable": target.stable,
                "testing": target.testing,
                "scanned_version": target.scanned_version,
                "released_at": target.released_at,
                "archived": target.archived,
                "rootfull": target.rootfull,
                "stars": target.stars,
                "status": primary_status,
                "images": target.images,
                "versions_scanned": versions_out,
                "counts": primary_counts,
                "max_cvss": primary_cvss,
                "max_severity": _max_severity(primary_counts),
                "cve_ids": primary_cves,
                "kev_cve_ids": primary_kevs,
            }
        )

    apps_out.sort(
        key=lambda a: (
            -a["counts"]["kev"],
            -a["counts"]["CRITICAL"],
            -a["counts"]["HIGH"],
            -a["counts"]["MEDIUM"],
            -a["counts"]["total"],
            a["name"].lower(),
            a["developer"].lower(),
        )
    )

    severity_totals = {sev: 0 for sev in SEVERITY_ORDER}
    fixable_totals = {sev: 0 for sev in SEVERITY_ORDER}
    images_scanned = 0
    images_pending = 0
    images_failed = 0
    for img in enriched_images.values():
        st = img["status"]
        if st == "scanned":
            images_scanned += 1
            for v in img.get("vulnerabilities") or []:
                sev = v.get("severity", "UNKNOWN")
                severity_totals[sev] = severity_totals.get(sev, 0) + 1
                if v.get("fixable"):
                    fixable_totals[sev] = fixable_totals.get(sev, 0) + 1
        elif st == "pending":
            images_pending += 1
        else:
            images_failed += 1

    apps_with_critical = sum(1 for a in apps_out if a["counts"]["CRITICAL"] > 0)
    apps_with_high = sum(1 for a in apps_out if a["counts"]["HIGH"] > 0)
    apps_with_kev = sum(1 for a in apps_out if a["counts"]["kev"] > 0)
    apps_clean = sum(1 for a in apps_out if a["status"] == "scanned" and a["counts"]["total"] == 0)
    apps_incomplete = sum(1 for a in apps_out if a["status"] in {"pending", "partial", "error"})

    unique_app_ids = {a["id"] for a in apps_out}
    forges_out: list[dict[str, Any]] = []
    for f in catalog.get("forges") or []:
        fid = f["id"]
        fres = forge_results.get(fid)
        forges_out.append(
            {
                "id": fid,
                "name": f.get("name", fid),
                "kind": f.get("kind", "community"),
                "url": f.get("url"),
                "alt_url": f.get("alt_url"),
                "homepage": f.get("homepage"),
                "repodata_status": fres.status if fres else "skipped",
                "repodata_error": fres.error if fres else None,
                "app_count": sum(1 for a in apps_out if fid in a["forges"]),
            }
        )

    return {
        "schema_version": REPORT_SCHEMA_VERSION,
        "generated_at": timestamp,
        "source_catalog": {
            "url": catalog_url,
            "generated_at": catalog.get("generated_at"),
        },
        "scanner": {
            "tool": "trivy",
            "version": trivy_version,
            "db_updated_at": db_updated_at,
            "kev_enabled": bool(kev_lookup),
        },
        "summary": {
            "forges_total": len([f for f in forges_out if f["repodata_status"] != "skipped"]),
            "apps_total": len(unique_app_ids),
            "variants_total": len(apps_out),
            "images_total": len(enriched_images),
            "images_scanned": images_scanned,
            "images_pending": images_pending,
            "images_failed": images_failed,
            "apps_with_critical": apps_with_critical,
            "apps_with_high": apps_with_high,
            "apps_with_kev": apps_with_kev,
            "apps_clean": apps_clean,
            "apps_incomplete": apps_incomplete,
            "unique_cves": len(enriched_cves),
            "unique_kev_cves": sum(1 for c in enriched_cves.values() if c.get("kev")),
            "severity_totals": severity_totals,
            "fixable_totals": fixable_totals,
        },
        "forges": forges_out,
        "cves": enriched_cves,
        "images": enriched_images,
        "apps": apps_out,
    }


def build_web_index_report(full_report: dict[str, Any]) -> dict[str, Any]:
    """Create a compact web/API index JSON that references per-image detail files."""
    lean_cves: dict[str, dict[str, Any]] = {}
    for cid, c in full_report["cves"].items():
        title = c.get("title") or c.get("description") or None
        if title and len(title) > 150:
            title = title[:149].rstrip() + "…"
        rec: dict[str, Any] = {
            "id": cid,
            "severity": c["severity"],
            "cvss_score": c.get("cvss_score"),
            "title": title,
            "primary_url": c.get("primary_url"),
            "kev": bool(c.get("kev")),
        }
        if c.get("kev_date_added"):
            rec["kev_date_added"] = c["kev_date_added"]
        lean_cves[cid] = rec

    lean_images: dict[str, dict[str, Any]] = {}
    for ref, img in full_report["images"].items():
        lean_images[ref] = {
            "ref": img["ref"],
            "registry": img["registry"],
            "digest": img.get("digest"),
            "status": img["status"],
            "error": img.get("error"),
            "os": img.get("os"),
            "scanned_at": img.get("scanned_at"),
            "sbom_cached": bool(img.get("sbom_cached")),
            "counts": img["counts"],
            "packages": img.get("packages") or [],
            "cve_ids": img.get("cve_ids") or [],
            "detail_file": img.get("detail_file"),
        }

    lean_apps: list[dict[str, Any]] = []
    for app in full_report["apps"]:
        # Omit redundant per-app full cve_ids array (derivable from images[ref].cve_ids); keep kev_cve_ids & counts.
        lean_app = {k: v for k, v in app.items() if k != "cve_ids"}
        lean_apps.append(lean_app)

    return {
        "schema_version": full_report["schema_version"],
        "generated_at": full_report["generated_at"],
        "source_catalog": full_report["source_catalog"],
        "scanner": full_report["scanner"],
        "summary": full_report["summary"],
        "forges": full_report["forges"],
        "cves": lean_cves,
        "images": lean_images,
        "apps": lean_apps,
    }


def write_json_atomic(path: Path, data: Any, *, indent: int | None = None) -> None:
    """Write JSON atomically via a temporary sibling file."""
    path = Path(path)
    path.parent.mkdir(parents=True, exist_ok=True)
    tmp = path.with_suffix(path.suffix + ".tmp")
    if indent is None:
        text = json.dumps(data, ensure_ascii=False, separators=(",", ":")) + "\n"
    else:
        text = json.dumps(data, ensure_ascii=False, indent=indent) + "\n"
    tmp.write_text(text, encoding="utf-8")
    tmp.replace(path)


def write_report_bundle(
    output_path: Path,
    full_report: dict[str, Any],
    *,
    details_subdir: str = "details",
    write_full_gzip: bool = True,
) -> dict[str, Path]:
    """Write lean index JSON, per-image detail JSONs, and optional full gzipped archive."""
    output_path = Path(output_path)
    base_dir = output_path.parent
    base_dir.mkdir(parents=True, exist_ok=True)

    # 1. Lean index JSON (fast in browser & clean for jq/Python scripts)
    index_report = build_web_index_report(full_report)
    write_json_atomic(output_path, index_report, indent=None)
    written: dict[str, Path] = {"index": output_path}

    # 2. Per-image detail JSON files (lazy-loaded on App Detail view)
    details_dir = base_dir / details_subdir
    details_dir.mkdir(parents=True, exist_ok=True)
    active_files: set[str] = set()
    for ref, img in full_report["images"].items():
        rel = img.get("detail_file") or image_detail_relpath(ref, details_subdir=details_subdir)
        dest = base_dir / rel
        active_files.add(dest.name)
        detail_payload = {
            "ref": img["ref"],
            "registry": img["registry"],
            "digest": img.get("digest"),
            "status": img["status"],
            "error": img.get("error"),
            "os": img.get("os"),
            "scanned_at": img.get("scanned_at"),
            "sbom_cached": bool(img.get("sbom_cached")),
            "counts": img["counts"],
            "vulnerabilities": img.get("vulnerabilities") or [],
        }
        write_json_atomic(dest, detail_payload, indent=None)

    # Clean up stale detail files from removed images
    for old_file in details_dir.glob("*.json"):
        if old_file.name not in active_files:
            old_file.unlink(missing_ok=True)
    written["details_dir"] = details_dir

    # 3. Full single-file gzipped archive (contains every vulnerability & full CVE descriptions)
    if write_full_gzip:
        gz_path = output_path.with_name(f"{output_path.stem}-full.json.gz")
        tmp_gz = gz_path.with_suffix(".gz.tmp")
        raw_bytes = (json.dumps(full_report, ensure_ascii=False, separators=(",", ":")) + "\n").encode("utf-8")
        with gzip.open(tmp_gz, "wb", compresslevel=6) as fh:
            fh.write(raw_bytes)
        tmp_gz.replace(gz_path)
        written["full_gzip"] = gz_path

    return written


def update_stats(stats_path: Path, report: dict[str, Any]) -> dict[str, Any]:
    """Append or update today's UTC daily snapshot in stats.json for historical trend charts."""
    stats_path = Path(stats_path)
    existing: dict[str, Any] = {"generated_at": report["generated_at"], "history": []}
    if stats_path.exists():
        try:
            loaded = json.loads(stats_path.read_text(encoding="utf-8"))
            if isinstance(loaded, dict) and isinstance(loaded.get("history"), list):
                existing = loaded
        except Exception:
            pass

    date_str = str(report["generated_at"])[:10]
    summary = report["summary"]
    point = {
        "date": date_str,
        "variants_total": summary["variants_total"],
        "images_total": summary["images_total"],
        "images_scanned": summary["images_scanned"],
        "apps_with_critical": summary["apps_with_critical"],
        "apps_with_high": summary["apps_with_high"],
        "apps_with_kev": summary["apps_with_kev"],
        "apps_clean": summary["apps_clean"],
        "unique_cves": summary["unique_cves"],
        "unique_kev_cves": summary["unique_kev_cves"],
        "critical_total": summary["severity_totals"].get("CRITICAL", 0),
        "high_total": summary["severity_totals"].get("HIGH", 0),
        "medium_total": summary["severity_totals"].get("MEDIUM", 0),
        "low_total": summary["severity_totals"].get("LOW", 0),
    }

    history = [h for h in existing["history"] if h.get("date") != date_str]
    history.append(point)
    history.sort(key=lambda h: h["date"])

    updated = {
        "generated_at": report["generated_at"],
        "history": history,
    }
    write_json_atomic(stats_path, updated, indent=1)
    return updated
