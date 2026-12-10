"""POST events as JSON to a generic HTTP webhook."""

from __future__ import annotations

import ipaddress
import json
import socket
import sys
import urllib.error
import urllib.parse
import urllib.request
from typing import Any

from certminder.models import Event
from certminder.notifiers.base import RemoteNotifier


def _is_unsafe_ip(address: str) -> bool:
    """Return True if ``address`` is a non-global IP (loopback, private, etc.)."""
    ip = ipaddress.ip_address(address)
    return not ip.is_global


def _check_url_host(url: str, *, allow_private_urls: bool) -> None:
    """Validate the URL hostname statically (before any network I/O)."""
    parsed = urllib.parse.urlsplit(url)
    host = (parsed.hostname or "").strip().lower()
    if not host:
        raise ValueError("webhook notifier 'url' must include a host")
    if allow_private_urls:
        return
    if host == "localhost" or host.endswith(".localhost"):
        raise ValueError(
            "webhook notifier refuses loopback host; set allow_private_urls: true to allow"
        )
    try:
        if _is_unsafe_ip(host):
            raise ValueError(
                "webhook notifier refuses non-public IP; set allow_private_urls: true to allow"
            )
    except ValueError as exc:
        if "refuses" in str(exc):
            raise
        # Host is a DNS name rather than an IP literal; resolved at delivery time.


def _check_resolved_ips(url: str) -> None:
    """Ensure every IP returned by DNS for ``url`` is globally routable."""
    parsed = urllib.parse.urlsplit(url)
    host = parsed.hostname
    if not host:
        raise urllib.error.URLError("webhook URL has no host")
    port = parsed.port or (443 if parsed.scheme.lower() == "https" else 80)
    infos = socket.getaddrinfo(host, port, type=socket.SOCK_STREAM)
    for _family, _type, _proto, _canon, sockaddr in infos:
        ip_str = str(sockaddr[0])
        if _is_unsafe_ip(ip_str):
            raise urllib.error.URLError(
                "webhook destination resolved to a non-public IP "
                "(set allow_private_urls: true to allow)"
            )


class _NoRedirectHandler(urllib.request.HTTPRedirectHandler):
    """Refuse HTTP redirects so POST payloads and auth headers cannot be redirected."""

    def redirect_request(
        self,
        req: urllib.request.Request,
        fp: Any,
        code: int,
        msg: str,
        headers: Any,
        newurl: str,
    ) -> None:
        raise urllib.error.HTTPError(
            req.full_url,
            code,
            f"redirect refused ({code}); set follow_redirects: true to allow",
            headers,
            fp,
        )


class WebhookNotifier(RemoteNotifier):
    """Deliver events as a JSON array to an arbitrary endpoint."""

    name = "webhook"
    delivery_errors = (urllib.error.URLError, OSError)

    def __init__(
        self,
        url: str,
        headers: dict[str, str] | None = None,
        timeout: float = 10.0,
        allow_private_urls: bool = False,
        follow_redirects: bool = False,
    ):
        if not url:
            raise ValueError("webhook notifier requires 'url'")
        scheme = urllib.parse.urlsplit(url).scheme.lower()
        if scheme not in ("http", "https"):
            raise ValueError("webhook notifier 'url' must be an http(s) URL")
        _check_url_host(url, allow_private_urls=allow_private_urls)
        if scheme == "http":
            # The URL itself is not printed: it may carry a token.
            print(
                "certminder: warning: the webhook notifier uses plain http://, "
                "so events and headers are sent unencrypted",
                file=sys.stderr,
            )
        self.url = url
        self.headers = {"Content-Type": "application/json", **(headers or {})}
        self.timeout = timeout
        self.allow_private_urls = allow_private_urls
        self.follow_redirects = follow_redirects

    def _payload(self, events: list[Event]) -> bytes:
        return json.dumps(
            [
                {
                    "target": e.target_name,
                    "kind": e.kind.value,
                    "severity": e.severity.value,
                    "message": e.message,
                    "details": e.details,
                }
                for e in events
            ]
        ).encode()

    def _deliver(self, events: list[Event]) -> None:
        if not self.allow_private_urls:
            _check_resolved_ips(self.url)
        request = urllib.request.Request(
            self.url,
            data=self._payload(events),
            headers=self.headers,
            method="POST",
        )
        if self.follow_redirects:
            with urllib.request.urlopen(request, timeout=self.timeout) as resp:
                resp.read()
        else:
            opener = urllib.request.build_opener(_NoRedirectHandler())
            with opener.open(request, timeout=self.timeout) as resp:
                resp.read()
