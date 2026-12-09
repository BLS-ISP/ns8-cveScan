"""Fetches CISA's Known Exploited Vulnerabilities (KEV) catalog for CVE prioritization."""

from __future__ import annotations

import logging
from typing import Any

from scanner.catalog import JsonFetcher, RequestsJsonFetcher
from scanner.config import DEFAULT_KEV_URL

log = logging.getLogger(__name__)


def fetch_kev_catalog(
    url: str = DEFAULT_KEV_URL,
    http: JsonFetcher | None = None,
    timeout: int = 20,
) -> dict[str, dict[str, Any]]:
    """Fetch CISA KEV catalog and return mapping keyed by CVE ID. Never raises on network failure."""
    fetcher = http or RequestsJsonFetcher()
    try:
        data = fetcher.get_json(url, timeout=timeout)
    except Exception as exc:
        log.warning("Could not fetch CISA KEV catalog from %s: %s", url, exc)
        return {}

    vulns = data.get("vulnerabilities") if isinstance(data, dict) else None
    if not isinstance(vulns, list):
        return {}

    kev_map: dict[str, dict[str, Any]] = {}
    for item in vulns:
        cve_id = (item.get("cveID") or "").strip().upper()
        if not cve_id:
            continue
        kev_map[cve_id] = {
            "date_added": item.get("dateAdded"),
            "due_date": item.get("dueDate"),
            "ransomware_use": item.get("knownRansomwareCampaignUse"),
            "required_action": item.get("requiredAction"),
        }
    return kev_map
