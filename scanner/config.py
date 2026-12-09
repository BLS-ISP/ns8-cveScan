"""Shared constants and configuration for ns8-cveCheck."""

from dataclasses import dataclass, field
from pathlib import Path

DEFAULT_CATALOG_URL = "https://nethserver.github.io/ns8-apps/catalog.json"
DEFAULT_KEV_URL = "https://www.cisa.gov/sites/default/files/feeds/known_exploited_vulnerabilities.json"
DEFAULT_USER_AGENT = "ns8-cveScan/0.1 (+https://github.com/BLS-ISP/ns8-cveScan)"

SEVERITY_ORDER = ("CRITICAL", "HIGH", "MEDIUM", "LOW", "UNKNOWN")
SEVERITY_RANK = {sev: idx for idx, sev in enumerate(SEVERITY_ORDER)}

REPORT_SCHEMA_VERSION = "1.0.0"


@dataclass
class ScanConfig:
    """Runtime configuration for an NS8 CVE scan run."""

    catalog_source: str = DEFAULT_CATALOG_URL
    output_path: Path = field(default_factory=lambda: Path("docs/cve-report.json"))
    stats_path: Path | None = field(default_factory=lambda: Path("docs/stats.json"))
    sbom_cache_dir: Path = field(default_factory=lambda: Path(".sbom-cache"))
    trivy_cache_dir: Path = field(default_factory=lambda: Path(".trivy-cache"))
    trivy_mode: str = "auto"  # "auto", "native", "docker"
    trivy_docker_image: str = "aquasec/trivy:latest"
    forges: set[str] | None = None
    kinds: set[str] | None = None
    include_testing: bool = False
    include_module_image: bool = False
    limit_apps: int | None = None
    max_new_pulls: int | None = None
    max_dockerhub_pulls: int | None = None
    workers: int = 4
    skip_digest_check: bool = False
    skip_kev: bool = False
    kev_url: str = DEFAULT_KEV_URL
    prune_cache_days: int = 30
    http_timeout: int = 30
    trivy_timeout: int = 600
    write_full_gzip: bool = True
    details_subdir: str = "details"
