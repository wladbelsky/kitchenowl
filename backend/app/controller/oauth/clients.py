from __future__ import annotations

import ipaddress
import json
import os
import time
from dataclasses import dataclass
from urllib.parse import urlsplit

import requests
from requests_hardened import Config, Manager

from app.models import OAuthClient

DEFAULT_REDIRECT_HOSTS = "claude.ai,claude.com"
MAX_METADATA_BYTES = 64 * 1024
METADATA_CACHE_SECONDS = 600
AUTH_METHODS = ("none", "client_secret_post", "client_secret_basic")

# Client ID metadata documents are fetched from a URL the client chooses
_request_manager = Manager(
    Config(
        default_timeout=(2, 5),
        never_redirect=True,
        ip_filter_enable=True,
        ip_filter_allow_loopback_ips=False,
    )
)
_metadata_cache: dict[str, tuple[float, "Client"]] = {}


@dataclass
class Client:
    id: str
    name: str
    redirect_uris: list[str]
    model: OAuthClient | None = None

    def allows_redirect(self, redirect_uri: str) -> bool:
        if redirect_uri in self.redirect_uris:
            return True
        # Native apps listen on a random port (RFC 8252, 7.3)
        given = urlsplit(redirect_uri)
        if not _is_loopback(given.hostname):
            return False
        for registered in map(urlsplit, self.redirect_uris):
            if (
                _is_loopback(registered.hostname)
                and registered.scheme == given.scheme
                and registered.hostname == given.hostname
                and registered.path == given.path
                and registered.query == given.query
            ):
                return True
        return False

    def check_secret(self, secret: str | None) -> bool:
        return self.model.check_secret(secret) if self.model else True


def allowed_redirect_hosts() -> set[str]:
    hosts = os.getenv("MCP_OAUTH_ALLOWED_REDIRECT_HOSTS", DEFAULT_REDIRECT_HOSTS)
    return {h.strip().lower() for h in hosts.split(",") if h.strip()}


def _is_loopback(host: str | None) -> bool:
    if not host:
        return False
    if host == "localhost":
        return True
    try:
        return ipaddress.ip_address(host).is_loopback
    except ValueError:
        return False


def _host_allowed(host: str | None) -> bool:
    allowed = allowed_redirect_hosts()
    return bool(host) and ("*" in allowed or host.lower() in allowed)


def redirect_uri_error(redirect_uri: object) -> str | None:
    """Where a client may send the user back to: an allowed host or this device."""
    if not isinstance(redirect_uri, str) or len(redirect_uri) > 2048:
        return "redirect_uris must be URLs"
    url = urlsplit(redirect_uri)
    if url.fragment or url.username or url.password:
        return f"{redirect_uri} must not contain a fragment or credentials"
    if url.scheme == "http" and _is_loopback(url.hostname):
        return None
    if url.scheme != "https":
        return f"{redirect_uri} must use https"
    if _is_loopback(url.hostname) or _host_allowed(url.hostname):
        return None
    return (
        f"The host {url.hostname} is not allowed as a redirect target. The server "
        "admin can allow it with MCP_OAUTH_ALLOWED_REDIRECT_HOSTS"
    )


def is_metadata_document_url(client_id: str) -> bool:
    url = urlsplit(client_id)
    return url.scheme == "https" and bool(url.hostname) and url.path not in ("", "/")


def _fetch(url: str) -> requests.Response:
    return _request_manager.send_request(
        "GET", url, headers={"Accept": "application/json"}, stream=True
    )


def _fetch_metadata_client(client_id: str) -> Client | None:
    # Only fetch from hosts we would also redirect to
    if not _host_allowed(urlsplit(client_id).hostname):
        return None
    cached = _metadata_cache.get(client_id)
    if cached and cached[0] > time.monotonic():
        return cached[1]
    try:
        resp = _fetch(client_id)
        if resp.status_code != 200:
            return None
        body = resp.raw.read(MAX_METADATA_BYTES + 1, decode_content=True)
        if len(body) > MAX_METADATA_BYTES:
            return None
        document = json.loads(body)
    except requests.RequestException, ValueError:
        return None
    if not isinstance(document, dict) or document.get("client_id") != client_id:
        return None
    redirect_uris = document.get("redirect_uris")
    if (
        not isinstance(redirect_uris, list)
        or not redirect_uris
        or any(redirect_uri_error(uri) for uri in redirect_uris)
        or document.get("token_endpoint_auth_method", "none") != "none"
    ):
        return None
    client = Client(
        id=client_id,
        name=clean_name(document.get("client_name")),
        redirect_uris=redirect_uris,
    )
    if len(_metadata_cache) > 256:
        _metadata_cache.clear()
    _metadata_cache[client_id] = (time.monotonic() + METADATA_CACHE_SECONDS, client)
    return client


def clean_name(name: object) -> str:
    if not isinstance(name, str) or not name.strip():
        return "MCP client"
    return " ".join(name.split())[:64]


def find_client(client_id: str | None) -> Client | None:
    if not client_id or len(client_id) > 2048:
        return None
    if is_metadata_document_url(client_id):
        return _fetch_metadata_client(client_id)
    model = OAuthClient.find_by_id(client_id)
    if not model:
        return None
    return Client(
        id=model.id, name=model.name, redirect_uris=model.redirect_uris, model=model
    )
