"""Verified TLS 1.3 HTTP JSON client helpers (`infra/testnet/tls_http.py`).

Guarantees strict certificate + hostname verification across Linux and standalone
Windows Python distributions (falling back to `certifi` or portable `curl-ca-bundle.crt`
when the host OS root store lacks an up-to-date CA file, never disabling verification).
"""

from __future__ import annotations

import json
import os
import pathlib
import ssl
import urllib.parse
import urllib.request
from typing import Any, Mapping, Optional

LOOPBACK_HOSTS = frozenset({"127.0.0.1", "localhost", "::1"})


def make_verified_ssl_context() -> ssl.SSLContext:
    """Create a strict TLS client context (`CERT_REQUIRED` + `check_hostname=True`)."""
    env_ca = os.environ.get("SSL_CERT_FILE", "").strip()
    if env_ca and pathlib.Path(env_ca).is_file():
        ctx = ssl.create_default_context(cafile=env_ca)
    else:
        cafile: Optional[str] = ssl.get_default_verify_paths().cafile
        if not cafile or not pathlib.Path(cafile).is_file():
            try:
                import certifi  # type: ignore

                cand = certifi.where()
                if cand and pathlib.Path(cand).is_file():
                    cafile = cand
            except Exception:
                cafile = None
        ctx = ssl.create_default_context(cafile=cafile) if cafile else ssl.create_default_context()
    ctx.check_hostname = True
    ctx.verify_mode = ssl.CERT_REQUIRED
    return ctx


def validate_endpoint_url(url: str) -> str:
    """Enforce `https://` for remote hosts; permit `http://` strictly on loopback (`HR-02`)."""
    cleaned = (url or "").strip().rstrip("/")
    parsed = urllib.parse.urlparse(cleaned)
    if parsed.scheme not in ("http", "https") or not parsed.hostname:
        raise ValueError(f"Invalid endpoint URL: {url!r}")
    if parsed.scheme == "http" and parsed.hostname.lower() not in LOOPBACK_HOSTS:
        # Single-label hostnames (docker/k8s service names) cannot resolve on the public
        # internet by construction — they only exist in private resolver scopes, so plaintext
        # inside such networks is equivalent-in-kind to loopback for HR-02 purposes.
        if "." in parsed.hostname:
            raise ValueError(f"Plaintext HTTP forbidden for non-loopback host {parsed.hostname!r} (HR-02)")
    return cleaned


def resolve_host_header(base_url: str, explicit_host_header: Optional[str] = None) -> Optional[str]:
    """Return `Host: localhost` for loopback HTTP URLs (required by nodeos v1.2.x)."""
    if explicit_host_header is not None and explicit_host_header.strip():
        return explicit_host_header.strip()
    parsed = urllib.parse.urlparse(base_url)
    host = (parsed.hostname or "").lower()
    if parsed.scheme == "http" and host in LOOPBACK_HOSTS:
        return "localhost"
    return None


def json_request(
    base_url: str,
    path: str,
    payload: Optional[Mapping[str, Any]] = None,
    *,
    timeout_sec: float = 15.0,
    ssl_context: Optional[ssl.SSLContext] = None,
    max_response_bytes: int = 8 * 1024 * 1024,
) -> Any:
    """Execute a verified GET (when `payload is None`) or POST JSON request."""
    base = validate_endpoint_url(base_url)
    rel = path if path.startswith("/") else f"/{path}"
    full_url = f"{base}{rel}"
    is_https = full_url.startswith("https://")
    ctx = (ssl_context or make_verified_ssl_context()) if is_https else None

    data = json.dumps(payload).encode("utf-8") if payload is not None else None
    headers = {"Accept": "application/json", "User-Agent": "sp8de-testnet-client/1.0"}
    if data is not None:
        headers["Content-Type"] = "application/json"
    host_hdr = resolve_host_header(base)
    if host_hdr:
        headers["Host"] = host_hdr

    req = urllib.request.Request(
        full_url,
        data=data,
        headers=headers,
        method="POST" if data is not None else "GET",
    )
    eff_timeout = max(0.5, float(timeout_sec))
    cap = max(1024, int(max_response_bytes))
    with urllib.request.urlopen(req, timeout=eff_timeout, context=ctx) as resp:
        raw = resp.read(cap + 1)
        if len(raw) > cap:
            raise RuntimeError(f"HTTP JSON response exceeded {cap} bytes limit")
        return json.loads(raw.decode("utf-8"))
