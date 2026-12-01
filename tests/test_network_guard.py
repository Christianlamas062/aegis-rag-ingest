"""Offline anti-SSRF network guard tests: IPv4/IPv6-mapped blocks, redirects, byte caps & MIME."""

from __future__ import annotations

import httpx
import pytest

from aegis_rag_ingest.network_guard import (
    InvalidUrlError,
    NetworkGuard,
    RedirectLimitError,
    ResponseTooLargeError,
    SSRFBlockedError,
    UnsupportedContentTypeError,
    canonicalize_url,
    validate_ip_address,
)
from aegis_rag_ingest.policy import IngestPolicy


def test_canonicalize_url_strips_fragment_and_utm_and_blocks_credentials() -> None:
    clean, _ = canonicalize_url(
        "HTTPS://Docs.Example.COM:443/guide/setup?utm_source=x&ref=docs&UTM_MEDIUM=email#install"
    )
    assert clean == "https://docs.example.com/guide/setup?ref=docs"

    with pytest.raises(InvalidUrlError) as exc_info:
        canonicalize_url("https://user:secret@docs.example.com/private")
    assert exc_info.value.code == "EMBEDDED_CREDENTIALS"

    with pytest.raises(InvalidUrlError):
        canonicalize_url("https://docs.example.com@169.254.169.254/latest/meta-data/")

    with pytest.raises(InvalidUrlError):
        canonicalize_url("file:///etc/passwd")


@pytest.mark.parametrize(
    "bad_ip",
    [
        "127.0.0.1",
        "10.20.30.40",
        "172.16.0.5",
        "192.168.1.100",
        "169.254.169.254",
        "0.0.0.0",
        "224.0.0.1",
        "::1",
        "::ffff:127.0.0.1",
        "::ffff:169.254.169.254",
        "::ffff:10.0.0.1",
    ],
)
def test_validate_ip_address_blocks_private_loopback_link_local_and_ipv6_mapped(
    bad_ip: str,
) -> None:
    with pytest.raises(SSRFBlockedError):
        validate_ip_address(bad_ip)


def test_network_guard_blocks_blocked_domains_and_private_dns_resolutions() -> None:
    policy = IngestPolicy()
    guard = NetworkGuard(
        policy,
        dns_resolver=lambda host, port: ["93.184.216.34", "10.0.0.2"]
        if host == "dual.example.com"
        else ["93.184.216.34"],
        transport=httpx.MockTransport(lambda req: httpx.Response(200, text="ok")),
    )

    for forbidden_url in (
        "http://localhost/admin",
        "http://sub.localhost/admin",
        "https://metadata.google.internal/computeMetadata/v1/",
        "https://[::ffff:127.0.0.1]/metrics",
        "https://dual.example.com/feed",
    ):
        with pytest.raises(SSRFBlockedError):
            guard.fetch(forbidden_url)


def test_network_guard_enforces_redirect_revalidation_to_imds_and_max_redirects() -> None:
    def handler(request: httpx.Request) -> httpx.Response:
        if str(request.url) == "https://redirector.example.com/start":
            return httpx.Response(
                302,
                headers={"Location": "http://169.254.169.254/latest/meta-data/iam/"},
            )
        if str(request.url) == "https://loop.example.com/1":
            return httpx.Response(302, headers={"Location": "/2"})
        if str(request.url) == "https://loop.example.com/2":
            return httpx.Response(302, headers={"Location": "/3"})
        return httpx.Response(200, headers={"Content-Type": "text/html"}, text="<p>ok</p>")

    policy = IngestPolicy(max_redirects=1)
    guard = NetworkGuard(
        policy,
        dns_resolver=lambda host, port: ["93.184.216.34"],
        transport=httpx.MockTransport(handler),
    )

    with pytest.raises(SSRFBlockedError):
        guard.fetch("https://redirector.example.com/start")

    with pytest.raises(RedirectLimitError):
        guard.fetch("https://loop.example.com/1")


def test_network_guard_enforces_response_size_cap_content_type_and_allowlist() -> None:
    def handler(request: httpx.Request) -> httpx.Response:
        if request.url.path == "/huge":
            return httpx.Response(
                200,
                headers={"Content-Type": "text/html"},
                content=b"A" * 512,
            )
        if request.url.path == "/binary":
            return httpx.Response(
                200,
                headers={"Content-Type": "application/pdf"},
                content=b"%PDF-1.7",
            )
        return httpx.Response(
            200,
            headers={"Content-Type": "text/html; charset=utf-8"},
            text="<h1>Allowed Docs</h1><p>Valid body</p>",
        )

    policy = IngestPolicy(
        allowed_domains=["trusted.example.com"],
        max_response_bytes=256,
    )
    guard = NetworkGuard(
        policy,
        dns_resolver=lambda host, port: ["93.184.216.34"],
        transport=httpx.MockTransport(handler),
    )

    with pytest.raises(SSRFBlockedError):
        guard.fetch("https://unlisted.example.org/docs")

    with pytest.raises(ResponseTooLargeError):
        guard.fetch("https://docs.trusted.example.com/huge")

    with pytest.raises(UnsupportedContentTypeError):
        guard.fetch("https://docs.trusted.example.com/binary")

    ok_res = guard.fetch("https://sub.trusted.example.com/guide?utm_campaign=launch#top")
    assert ok_res.canonical_url == "https://sub.trusted.example.com/guide"
    assert ok_res.content_type == "text/html"
    assert ok_res.resolved_ips == ["93.184.216.34"]
