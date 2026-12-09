"""Trivy runner (native binary or Docker container) and vulnerability report parser."""

from __future__ import annotations

import base64
import json
import logging
import os
import re
import shutil
import subprocess
import tempfile
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

from scanner.config import SEVERITY_ORDER, SEVERITY_RANK
from scanner.registry import parse_image_ref

log = logging.getLogger(__name__)

_SBOM_TARGET_PARENS_RE = re.compile(r"^.*?\.cdx\.json\s*\((.+)\)\s*$")
_SBOM_TARGET_BARE_RE = re.compile(r"^.*?\.cdx\.json\s*$")


class TrivyError(RuntimeError):
    """Raised when a Trivy invocation fails."""


def clean_trivy_target(raw_target: str | None) -> str:
    """Strip temporary SBOM file path prefixes from Trivy target names."""
    text = (raw_target or "").strip()
    if not text:
        return "unknown"
    m = _SBOM_TARGET_PARENS_RE.match(text)
    if m:
        return m.group(1).strip()
    if _SBOM_TARGET_BARE_RE.match(text):
        return "sbom"
    return text


def extract_cvss(cvss_map: dict[str, Any] | None) -> tuple[float | None, str | None]:
    """Extract the preferred CVSS score and vector (NVD v3 preferred, else highest v3, else v2)."""
    if not isinstance(cvss_map, dict) or not cvss_map:
        return None, None

    nvd = cvss_map.get("nvd")
    if isinstance(nvd, dict) and nvd.get("V3Score") is not None:
        return float(nvd["V3Score"]), nvd.get("V3Vector")

    best_v3: tuple[float, str | None] | None = None
    best_v2: tuple[float, str | None] | None = None
    for entry in cvss_map.values():
        if not isinstance(entry, dict):
            continue
        if entry.get("V3Score") is not None:
            score = float(entry["V3Score"])
            if best_v3 is None or score > best_v3[0]:
                best_v3 = (score, entry.get("V3Vector"))
        elif entry.get("V2Score") is not None:
            score = float(entry["V2Score"])
            if best_v2 is None or score > best_v2[0]:
                best_v2 = (score, entry.get("V2Vector"))

    if best_v3 is not None:
        return best_v3
    if best_v2 is not None:
        return best_v2
    return None, None


def parse_trivy_version(output: str) -> tuple[str | None, str | None]:
    """Parse Trivy CLI version and vulnerability DB UpdatedAt from JSON or text output."""
    text = (output or "").strip()
    if not text:
        return None, None
    try:
        data = json.loads(text)
        if isinstance(data, dict):
            ver = data.get("Version")
            db = data.get("VulnerabilityDB") or {}
            return (str(ver) if ver else None, db.get("UpdatedAt"))
    except json.JSONDecodeError:
        pass

    ver_match = re.search(r"Version:\s*([^\s]+)", text)
    db_match = re.search(r"UpdatedAt:\s*(.+)", text)
    return (
        ver_match.group(1).strip() if ver_match else None,
        db_match.group(1).strip() if db_match else None,
    )


def _normalize_severity(raw: str | None) -> str:
    sev = (raw or "UNKNOWN").strip().upper()
    return sev if sev in SEVERITY_RANK else "UNKNOWN"


def _truncate(text: str | None, limit: int = 600) -> str | None:
    if not text:
        return None
    cleaned = " ".join(text.split())
    if len(cleaned) <= limit:
        return cleaned
    return cleaned[: limit - 1].rstrip() + "…"


def _extract_os_label(metadata: dict[str, Any]) -> str | None:
    os_obj = metadata.get("OS")
    if isinstance(os_obj, dict):
        family = (os_obj.get("Family") or "").strip()
        name = (os_obj.get("Name") or "").strip()
        label = f"{family} {name}".strip()
        return label or None
    return None


def _extract_repo_digest(metadata: dict[str, Any]) -> str | None:
    for item in metadata.get("RepoDigests") or []:
        if isinstance(item, str) and "@sha256:" in item:
            return "sha256:" + item.split("@sha256:", 1)[1].strip()
    return None


def parse_trivy_report(
    *,
    image_ref: str,
    raw_report: dict[str, Any],
    digest: str | None,
    sbom_cached: bool,
    scanned_at: str | None = None,
) -> tuple[dict[str, Any], dict[str, dict[str, Any]]]:
    """Normalize a Trivy JSON vulnerability report into compact image findings and CVE metadata."""
    parsed_ref = parse_image_ref(image_ref)
    metadata = raw_report.get("Metadata") or {}
    os_label = _extract_os_label(metadata)
    effective_digest = digest or _extract_repo_digest(metadata)

    vulns: list[dict[str, Any]] = []
    cve_meta: dict[str, dict[str, Any]] = {}
    seen_keys: set[tuple[str, str, str, str]] = set()

    for res in raw_report.get("Results") or []:
        target = clean_trivy_target(res.get("Target"))
        target_type = res.get("Type") or res.get("Class") or "unknown"
        for v in res.get("Vulnerabilities") or []:
            cve_id = (v.get("VulnerabilityID") or "").strip()
            if not cve_id:
                continue
            pkg_name = (v.get("PkgName") or "").strip() or "unknown"
            installed = (v.get("InstalledVersion") or "").strip() or ""
            dedup_key = (cve_id, pkg_name, installed, target)
            if dedup_key in seen_keys:
                continue
            seen_keys.add(dedup_key)

            severity = _normalize_severity(v.get("Severity"))
            cvss_score, cvss_vector = extract_cvss(v.get("CVSS"))
            fixed_version = (v.get("FixedVersion") or "").strip() or None
            fixable = bool(fixed_version)

            vulns.append(
                {
                    "cve_id": cve_id,
                    "pkg_name": pkg_name,
                    "installed_version": installed,
                    "fixed_version": fixed_version,
                    "fixable": fixable,
                    "target": target,
                    "target_type": target_type,
                    "severity": severity,
                    "cvss_score": cvss_score,
                }
            )

            existing = cve_meta.get(cve_id)
            if existing is None or SEVERITY_RANK[severity] < SEVERITY_RANK[existing["severity"]]:
                cve_meta[cve_id] = {
                    "id": cve_id,
                    "severity": severity,
                    "cvss_score": cvss_score,
                    "cvss_vector": cvss_vector,
                    "title": _truncate(v.get("Title"), 240),
                    "description": _truncate(v.get("Description"), 600),
                    "primary_url": v.get("PrimaryURL"),
                    "published_date": v.get("PublishedDate"),
                    "last_modified_date": v.get("LastModifiedDate"),
                    "cwe_ids": list(v.get("CweIDs") or []),
                }
            elif existing and existing.get("cvss_score") is None and cvss_score is not None:
                existing["cvss_score"] = cvss_score
                existing["cvss_vector"] = cvss_vector

    vulns.sort(
        key=lambda item: (
            SEVERITY_RANK.get(item["severity"], 99),
            -(item["cvss_score"] or 0.0),
            item["cve_id"],
            item["pkg_name"],
        )
    )

    counts = {sev: 0 for sev in SEVERITY_ORDER}
    fixable_count = 0
    for item in vulns:
        counts[item["severity"]] += 1
        if item["fixable"]:
            fixable_count += 1
    counts["total"] = len(vulns)
    counts["fixable"] = fixable_count
    counts["kev"] = 0

    scan_result = {
        "ref": image_ref,
        "registry": parsed_ref.registry,
        "digest": effective_digest,
        "status": "scanned",
        "error": None,
        "os": os_label,
        "scanned_at": scanned_at or datetime.now(timezone.utc).isoformat(timespec="seconds"),
        "sbom_cached": sbom_cached,
        "counts": counts,
        "vulnerabilities": vulns,
    }
    return scan_result, cve_meta


class TrivyRunner:
    """Executes Trivy commands using either a native binary or Docker container."""

    def __init__(
        self,
        *,
        trivy_cache_dir: Path,
        mode: str = "auto",
        docker_image: str = "aquasec/trivy:latest",
        timeout: int = 300,
    ) -> None:
        self.trivy_cache_dir = Path(trivy_cache_dir).resolve()
        self.trivy_cache_dir.mkdir(parents=True, exist_ok=True)
        self.docker_image = docker_image
        self.timeout = timeout
        self.mode = self._resolve_mode(mode)
        self._docker_config_dir: Path | None = None
        self._init_registry_auth_config()

    @staticmethod
    def _resolve_mode(mode: str) -> str:
        if mode == "native":
            if not shutil.which("trivy"):
                raise TrivyError("Trivy mode 'native' requested, but 'trivy' binary was not found on PATH.")
            return "native"
        if mode == "docker":
            if not shutil.which("docker"):
                raise TrivyError("Trivy mode 'docker' requested, but 'docker' binary was not found on PATH.")
            return "docker"
        if shutil.which("trivy"):
            return "native"
        if shutil.which("docker"):
            return "docker"
        raise TrivyError("Neither 'trivy' nor 'docker' is available on PATH.")

    def _init_registry_auth_config(self) -> None:
        """Create a temporary Docker config.json for multi-registry auth (Docker Hub + GHCR) if credentials exist."""
        auths: dict[str, dict[str, str]] = {}
        dh_user = os.environ.get("DOCKERHUB_USERNAME")
        dh_token = os.environ.get("DOCKERHUB_TOKEN")
        if dh_user and dh_token:
            encoded = base64.b64encode(f"{dh_user}:{dh_token}".encode("utf-8")).decode("ascii")
            auths["https://index.docker.io/v1/"] = {"auth": encoded}

        gh_token = os.environ.get("GITHUB_TOKEN")
        if gh_token:
            encoded = base64.b64encode(f"oauth2:{gh_token}".encode("utf-8")).decode("ascii")
            auths["ghcr.io"] = {"auth": encoded}

        if not auths:
            return

        cfg_dir = Path(tempfile.mkdtemp(prefix="ns8-trivy-auth-"))
        cfg_file = cfg_dir / "config.json"
        cfg_file.write_text(json.dumps({"auths": auths}), encoding="utf-8")
        try:
            os.chmod(cfg_file, 0o600)
        except OSError:
            pass
        self._docker_config_dir = cfg_dir

    def close(self) -> None:
        """Clean up temporary registry auth config directory."""
        if self._docker_config_dir and self._docker_config_dir.exists():
            shutil.rmtree(self._docker_config_dir, ignore_errors=True)
            self._docker_config_dir = None

    def _run(
        self,
        args: list[str],
        *,
        extra_mounts: list[tuple[Path, str]] | None = None,
        cache_dir: Path | None = None,
    ) -> subprocess.CompletedProcess[str]:
        effective_cache = (cache_dir or self.trivy_cache_dir).resolve()
        effective_cache.mkdir(parents=True, exist_ok=True)

        env = os.environ.copy()
        if self.mode == "native":
            if self._docker_config_dir:
                env["DOCKER_CONFIG"] = str(self._docker_config_dir)
            cmd = ["trivy", "--cache-dir", str(effective_cache), *args]
        else:
            cmd = [
                "docker",
                "run",
                "--rm",
                "-v",
                f"{effective_cache}:/root/.cache/trivy",
            ]
            if self._docker_config_dir:
                cmd.extend(["-v", f"{self._docker_config_dir}:/root/.docker:ro", "-e", "DOCKER_CONFIG=/root/.docker"])
            for host_path, container_path in extra_mounts or []:
                cmd.extend(["-v", f"{host_path.resolve()}:{container_path}"])
            cmd.append(self.docker_image)
            cmd.extend(["--cache-dir", "/root/.cache/trivy", *args])

        proc = subprocess.run(
            cmd,
            capture_output=True,
            text=True,
            encoding="utf-8",
            errors="replace",
            timeout=self.timeout,
            env=env,
        )
        if proc.returncode != 0:
            err = (proc.stderr or proc.stdout or f"exit code {proc.returncode}").strip()
            raise TrivyError(err[-500:])
        return proc

    def version(self) -> tuple[str | None, str | None]:
        """Return (trivy_version, db_updated_at)."""
        try:
            proc = self._run(["--version", "--format", "json"])
            return parse_trivy_version(proc.stdout)
        except Exception:
            proc = self._run(["--version"])
            return parse_trivy_version(proc.stdout)

    def download_db(self) -> None:
        """Download or update the Trivy vulnerability DB once before parallel offline scans."""
        log.info("Refreshing Trivy vulnerability database...")
        self._run(["image", "--download-db-only", "--quiet"])

    def generate_sbom(self, image_ref: str, output_path: Path) -> None:
        """Pull remote image metadata/layers with isolated cache, emit CycloneDX SBOM, and auto-clean layers."""
        output_path = Path(output_path).resolve()
        output_path.parent.mkdir(parents=True, exist_ok=True)

        with tempfile.TemporaryDirectory(prefix="ns8-trivy-imgcache-") as tmp_cache:
            if self.mode == "native":
                self._run(
                    [
                        "image",
                        "--format",
                        "cyclonedx",
                        "--image-src",
                        "remote",
                        "--quiet",
                        "--output",
                        str(output_path),
                        image_ref,
                    ],
                    cache_dir=Path(tmp_cache),
                )
            else:
                self._run(
                    [
                        "image",
                        "--format",
                        "cyclonedx",
                        "--image-src",
                        "remote",
                        "--quiet",
                        "--output",
                        f"/work/{output_path.name}",
                        image_ref,
                    ],
                    extra_mounts=[(output_path.parent, "/work")],
                    cache_dir=Path(tmp_cache),
                )

    def scan_sbom(self, sbom_path: Path) -> dict[str, Any]:
        """Scan a CycloneDX SBOM offline against the already-downloaded Trivy vulnerability DB."""
        sbom_path = Path(sbom_path).resolve()
        with tempfile.TemporaryDirectory(prefix="ns8-trivy-out-") as out_dir:
            out_path = Path(out_dir) / "vuln.json"
            if self.mode == "native":
                self._run(
                    [
                        "sbom",
                        "--format",
                        "json",
                        "--skip-db-update",
                        "--offline-scan",
                        "--quiet",
                        "--output",
                        str(out_path),
                        str(sbom_path),
                    ]
                )
            else:
                self._run(
                    [
                        "sbom",
                        "--format",
                        "json",
                        "--skip-db-update",
                        "--offline-scan",
                        "--quiet",
                        "--output",
                        "/out/vuln.json",
                        f"/in/{sbom_path.name}",
                    ],
                    extra_mounts=[(sbom_path.parent, "/in"), (Path(out_dir), "/out")],
                )
            return json.loads(out_path.read_text(encoding="utf-8"))
