"""OCI Registry v2 image reference parsing and lightweight manifest digest resolution."""

from __future__ import annotations

import logging
import os
import re
from dataclasses import dataclass
from typing import Any

import requests
from requests.adapters import HTTPAdapter

from scanner.config import DEFAULT_USER_AGENT

log = logging.getLogger(__name__)

DOCKER_HUB_API_HOST = "registry-1.docker.io"
DOCKER_HUB_ALIASES = {"docker.io", "index.docker.io", "registry-1.docker.io"}

MANIFEST_ACCEPT = ", ".join(
    [
        "application/vnd.oci.image.index.v1+json",
        "application/vnd.docker.distribution.manifest.list.v2+json",
        "application/vnd.oci.image.manifest.v1+json",
        "application/vnd.docker.distribution.manifest.v2+json",
    ]
)

_AUTH_PARAM_RE = re.compile(r'([a-zA-Z0-9_-]+)="([^"]*)"')


@dataclass(frozen=True)
class ImageRef:
    """Normalized components of an OCI container image reference."""

    raw: str
    registry: str
    api_host: str
    repository: str
    tag: str | None
    digest: str | None

    @property
    def reference(self) -> str:
        """Manifest reference (digest if pinned, else tag)."""
        return self.digest or self.tag or "latest"

    @property
    def is_mutable_tag(self) -> bool:
        """True if this reference uses a floating/mutable tag like latest/stable/main."""
        if self.digest:
            return False
        tag = (self.tag or "latest").lower()
        return tag in {"latest", "stable", "nightly", "edge", "main", "master", "dev", "testing", "beta"}


def parse_image_ref(raw: str) -> ImageRef:
    """Parse an OCI image reference into registry, API host, repository, tag, and digest."""
    ref = raw.strip()
    digest: str | None = None
    if "@" in ref:
        ref, digest = ref.split("@", 1)

    parts = ref.split("/")
    if len(parts) > 1 and ("." in parts[0] or ":" in parts[0] or parts[0] == "localhost"):
        registry_raw = parts[0]
        remainder = "/".join(parts[1:])
    else:
        registry_raw = "docker.io"
        remainder = ref

    # Separate tag from repository (colons in registry already split off above).
    tag: str | None = None
    if ":" in remainder:
        repository, tag = remainder.rsplit(":", 1)
    else:
        repository = remainder
        tag = None if digest else "latest"

    reg_lower = registry_raw.lower()
    if reg_lower in DOCKER_HUB_ALIASES:
        registry = "docker.io"
        api_host = DOCKER_HUB_API_HOST
        if "/" not in repository:
            repository = f"library/{repository}"
    else:
        registry = reg_lower
        api_host = reg_lower

    return ImageRef(
        raw=raw.strip(),
        registry=registry,
        api_host=api_host,
        repository=repository,
        tag=tag,
        digest=digest,
    )


def parse_www_authenticate(header: str) -> tuple[str, dict[str, str]]:
    """Parse an HTTP WWW-Authenticate challenge header."""
    text = header.strip()
    if " " not in text:
        return text.lower(), {}
    scheme, rest = text.split(" ", 1)
    params = {m.group(1).lower(): m.group(2) for m in _AUTH_PARAM_RE.finditer(rest)}
    return scheme.lower(), params


class RegistryClient:
    """Resolves remote OCI image digests via HTTP HEAD requests (zero Docker Hub pull quota)."""

    def __init__(
        self,
        session: Any | None = None,
        *,
        dockerhub_user: str | None = None,
        dockerhub_token: str | None = None,
        github_token: str | None = None,
        timeout: int = 15,
    ) -> None:
        if session is None:
            sess = requests.Session()
            adapter = HTTPAdapter(pool_connections=24, pool_maxsize=24)
            sess.mount("https://", adapter)
            sess.mount("http://", adapter)
            sess.headers.update({"User-Agent": DEFAULT_USER_AGENT})
            self._session = sess
        else:
            self._session = session

        self._dockerhub_user = dockerhub_user if dockerhub_user is not None else os.environ.get("DOCKERHUB_USERNAME")
        self._dockerhub_token = dockerhub_token if dockerhub_token is not None else os.environ.get("DOCKERHUB_TOKEN")
        self._github_token = github_token if github_token is not None else os.environ.get("GITHUB_TOKEN")
        self._timeout = timeout

    def _auth_for_registry(self, registry: str) -> tuple[str, str] | None:
        if registry == "docker.io" and self._dockerhub_user and self._dockerhub_token:
            return (self._dockerhub_user, self._dockerhub_token)
        if registry == "ghcr.io" and self._github_token:
            return ("oauth2", self._github_token)
        return None

    def _fetch_bearer_token(self, params: dict[str, str], registry: str) -> str | None:
        realm = params.get("realm")
        if not realm:
            return None
        query: dict[str, str] = {}
        if params.get("service"):
            query["service"] = params["service"]
        if params.get("scope"):
            query["scope"] = params["scope"]
        auth = self._auth_for_registry(registry)
        resp = self._session.get(realm, params=query, auth=auth, timeout=self._timeout)
        if resp.status_code != 200:
            return None
        payload = resp.json()
        return payload.get("token") or payload.get("access_token")

    def resolve_digest(self, raw_ref: str) -> str | None:
        """Resolve the current manifest sha256 digest for an OCI image reference."""
        parsed = parse_image_ref(raw_ref)
        if parsed.digest:
            return parsed.digest

        scheme = "http" if parsed.api_host.startswith("localhost") else "https"
        url = f"{scheme}://{parsed.api_host}/v2/{parsed.repository}/manifests/{parsed.reference}"
        headers = {"Accept": MANIFEST_ACCEPT}

        try:
            resp = self._session.head(url, headers=headers, timeout=self._timeout, allow_redirects=True)
            if resp.status_code == 401:
                www_auth = resp.headers.get("WWW-Authenticate") or resp.headers.get("www-authenticate") or ""
                auth_scheme, params = parse_www_authenticate(www_auth)
                if auth_scheme == "bearer":
                    token = self._fetch_bearer_token(params, parsed.registry)
                    if token:
                        headers["Authorization"] = f"Bearer {token}"
                        resp = self._session.head(url, headers=headers, timeout=self._timeout, allow_redirects=True)

            if resp.status_code == 200:
                digest = resp.headers.get("Docker-Content-Digest") or resp.headers.get("docker-content-digest")
                if digest:
                    return digest.strip()
        except Exception as exc:
            log.debug("Digest resolution failed for %s: %s", raw_ref, exc)

        return None
