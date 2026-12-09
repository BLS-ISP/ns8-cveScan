"""Unit tests for scanner.registry."""

import pytest

from scanner.registry import (
    ImageRef,
    RegistryClient,
    parse_image_ref,
    parse_www_authenticate,
)


@pytest.mark.parametrize(
    "raw,expected_registry,expected_host,expected_repo,expected_tag,expected_digest",
    [
        ("redis:7.4.5-alpine", "docker.io", "registry-1.docker.io", "library/redis", "7.4.5-alpine", None),
        ("docker.io/redis:7.4.5-alpine", "docker.io", "registry-1.docker.io", "library/redis", "7.4.5-alpine", None),
        ("docker.io/library/mariadb:10.6.28", "docker.io", "registry-1.docker.io", "library/mariadb", "10.6.28", None),
        ("docker.io/roundcube/roundcubemail:1.7.6-apache", "docker.io", "registry-1.docker.io", "roundcube/roundcubemail", "1.7.6-apache", None),
        ("ghcr.io/nethserver/nextcloud-app:1.7.10", "ghcr.io", "ghcr.io", "nethserver/nextcloud-app", "1.7.10", None),
        ("quay.io/org/tool:v2.1@sha256:abcdef0123456789", "quay.io", "quay.io", "org/tool", "v2.1", "sha256:abcdef0123456789"),
        ("ghcr.io/nethserver/no-tag", "ghcr.io", "ghcr.io", "nethserver/no-tag", "latest", None),
        ("localhost:5000/team/svc:1.0", "localhost:5000", "localhost:5000", "team/svc", "1.0", None),
    ],
)
def test_parse_image_ref(raw, expected_registry, expected_host, expected_repo, expected_tag, expected_digest):
    parsed = parse_image_ref(raw)
    assert isinstance(parsed, ImageRef)
    assert parsed.registry == expected_registry
    assert parsed.api_host == expected_host
    assert parsed.repository == expected_repo
    assert parsed.tag == expected_tag
    assert parsed.digest == expected_digest


def test_parse_www_authenticate_bearer_header():
    header = 'Bearer realm="https://auth.docker.io/token",service="registry.docker.io",scope="repository:library/redis:pull"'
    scheme, params = parse_www_authenticate(header)
    assert scheme == "bearer"
    assert params["realm"] == "https://auth.docker.io/token"
    assert params["service"] == "registry.docker.io"
    assert params["scope"] == "repository:library/redis:pull"


class FakeResponse:
    def __init__(self, status_code, headers=None, json_data=None):
        self.status_code = status_code
        self.headers = headers or {}
        self._json = json_data

    def json(self):
        return self._json


class FakeSession:
    def __init__(self):
        self.calls = []

    def head(self, url, headers=None, timeout=15, allow_redirects=True):
        self.calls.append(("HEAD", url, headers or {}))
        if "Authorization" not in (headers or {}):
            return FakeResponse(
                401,
                headers={
                    "WWW-Authenticate": 'Bearer realm="https://auth.docker.io/token",service="registry.docker.io",scope="repository:library/redis:pull"'
                },
            )
        return FakeResponse(200, headers={"Docker-Content-Digest": "sha256:111122223333"})

    def get(self, url, params=None, auth=None, timeout=15):
        self.calls.append(("GET", url, params, auth))
        return FakeResponse(200, json_data={"token": "tok-abc"})


def test_resolve_digest_uses_pinned_digest_without_network():
    session = FakeSession()
    client = RegistryClient(session=session)
    digest = client.resolve_digest("docker.io/redis:7.4@sha256:deadbeef")
    assert digest == "sha256:deadbeef"
    assert session.calls == []


def test_resolve_digest_authenticates_bearer_and_returns_header():
    session = FakeSession()
    client = RegistryClient(session=session, dockerhub_user="u", dockerhub_token="p")
    digest = client.resolve_digest("docker.io/redis:7.4.5-alpine")
    assert digest == "sha256:111122223333"
    assert session.calls[0][0] == "HEAD"
    assert session.calls[1][0] == "GET"
    assert session.calls[1][3] == ("u", "p")
    assert session.calls[2][2]["Authorization"] == "Bearer tok-abc"
