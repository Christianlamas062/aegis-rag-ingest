"""Anti-SSRF URL canonicalizer, DNS/IP validator, and streaming redirect guard."""

from __future__ import annotations

import ipaddress
import socket
from typing import Any, Callable, Sequence
import urllib.parse

import httpx

from aegis_rag_ingest.models import FetchResult
from aegis_rag_ingest.policy import IngestPolicy

ALLOWED_CONTENT_TYPES: frozenset[str] = frozenset(
    {"text/html", "text/plain", "application/xhtml+xml"}
)
REDIRECT_STATUS_CODES: frozenset[int] = frozenset({301, 302, 303, 307, 308})

DnsResolver = Callable[[str, int], Sequence[str | tuple[Any, ...]]]


class NetworkGuardError(Exception):
    """Base structured failure raised when an outbound fetch violates security policy."""

    def __init__(self, code: str, detail: str) -> None:
        self.code = code
        self.detail = detail
        super().__init__(f"{code}: {detail}")


class InvalidUrlError(NetworkGuardError):
    """Raised on malformed URLs, disallowed schemes, or embedded userinfo credentials."""


class SSRFBlockedError(NetworkGuardError):
    """Raised when hostname, domain policy, or resolved IP targets a non-public address."""


class RedirectLimitError(NetworkGuardError):
    """Raised when redirect hops exceed `max_redirects` or omit `Location`."""


class ResponseTooLargeError(NetworkGuardError):
    """Raised when response `Content-Length` or streamed bytes exceed `max_response_bytes`."""


class UnsupportedContentTypeError(NetworkGuardError):
    """Raised when upstream `Content-Type` is not HTML/XHTML/plain text."""


def _extract_ip_string(entry: str | tuple[Any, ...]) -> str:
    if isinstance(entry, str):
        return entry
    sockaddr = entry[4]
    return str(sockaddr[0])


def _is_forbidden_ip_flag(ip_obj: ipaddress.IPv4Address | ipaddress.IPv6Address) -> bool:
    return bool(
        ip_obj.is_private
        or ip_obj.is_loopback
        or ip_obj.is_link_local
        or ip_obj.is_multicast
        or ip_obj.is_reserved
        or ip_obj.is_unspecified
    )


def validate_ip_address(raw_ip: str) -> ipaddress.IPv4Address | ipaddress.IPv6Address:
    """Validate that an IP address (and any embedded IPv4 in IPv6) is publicly routable."""
    cleaned = raw_ip.strip().strip("[]").split("%", 1)[0]
    try:
        ip_obj = ipaddress.ip_address(cleaned)
    except ValueError as exc:
        raise SSRFBlockedError("INVALID_IP_ADDRESS", f"Unparseable IP {raw_ip!r}") from exc

    if _is_forbidden_ip_flag(ip_obj):
        raise SSRFBlockedError("SSRF_FORBIDDEN_IP", f"Disallowed IP address range: {ip_obj}")

    if isinstance(ip_obj, ipaddress.IPv6Address):
        embedded_candidates = [ip_obj.ipv4_mapped, ip_obj.sixtofour]
        if ip_obj.teredo is not None:
            embedded_candidates.extend(ip_obj.teredo)
        for embedded in embedded_candidates:
            if embedded is not None and _is_forbidden_ip_flag(embedded):
                raise SSRFBlockedError(
                    "SSRF_EMBEDDED_IPV4_FORBIDDEN",
                    f"IPv6 address {ip_obj} embeds disallowed IPv4 {embedded}",
                )
    return ip_obj


def canonicalize_url(raw_url: str) -> tuple[str, urllib.parse.SplitResult]:
    """Validate scheme/credentials, strip fragment and `utm_*` tracking params, and normalize URL."""
    trimmed = raw_url.strip()
    if not trimmed:
        raise InvalidUrlError("EMPTY_URL", "URL must not be empty")
    if any(ord(c) < 32 or ord(c) == 127 or c.isspace() for c in trimmed):
        raise InvalidUrlError("INVALID_URL_CHARS", "URL contains whitespace or control characters")

    parsed = urllib.parse.urlsplit(trimmed)
    scheme = parsed.scheme.lower()
    if scheme not in {"http", "https"}:
        raise InvalidUrlError("DISALLOWED_SCHEME", f"Unsupported URL scheme: {scheme!r}")

    if "@" in parsed.netloc or parsed.username is not None or parsed.password is not None:
        raise InvalidUrlError("EMBEDDED_CREDENTIALS", "Embedded URL userinfo/credentials are forbidden")

    try:
        port = parsed.port
    except ValueError as exc:
        raise InvalidUrlError("INVALID_PORT", "URL port is invalid") from exc

    hostname = (parsed.hostname or "").strip().rstrip(".").lower()
    if not hostname:
        raise InvalidUrlError("MISSING_HOST", "URL must include a hostname")

    host_netloc = f"[{hostname}]" if ":" in hostname else hostname
    default_port = 80 if scheme == "http" else 443
    netloc = host_netloc if port is None or port == default_port else f"{host_netloc}:{port}"

    path = parsed.path or "/"
    filtered_params = [
        (k, v)
        for k, v in urllib.parse.parse_qsl(parsed.query, keep_blank_values=True)
        if not k.lower().startswith("utm_")
    ]
    clean_query = urllib.parse.urlencode(filtered_params, doseq=True)
    rebuilt = urllib.parse.urlunsplit((scheme, netloc, path, clean_query, ""))
    return rebuilt, urllib.parse.urlsplit(rebuilt)


def _default_dns_resolver(hostname: str, port: int) -> list[tuple[Any, ...]]:
    return socket.getaddrinfo(hostname, port, type=socket.SOCK_STREAM)


class NetworkGuard:
    """Zero-Trust HTTP/HTTPS fetcher enforcing DNS/IP anti-SSRF on every hop and byte caps."""

    def __init__(
        self,
        policy: IngestPolicy,
        *,
        dns_resolver: DnsResolver | None = None,
        transport: httpx.BaseTransport | None = None,
    ) -> None:
        self.policy = policy
        self._dns_resolver: DnsResolver = dns_resolver or _default_dns_resolver
        self._transport = transport

    def _validate_target(self, url: str) -> tuple[str, list[str]]:
        canonical, parsed = canonicalize_url(url)
        hostname = (parsed.hostname or "").strip().rstrip(".").lower()
        port = parsed.port or (80 if parsed.scheme == "http" else 443)

        allowed, domain_reason = self.policy.is_domain_allowed(hostname)
        if not allowed:
            raise SSRFBlockedError("DOMAIN_POLICY_BLOCKED", domain_reason)

        resolved_ips: list[str] = []
        try:
            literal_ip = validate_ip_address(hostname)
            resolved_ips.append(str(literal_ip))
            return canonical, resolved_ips
        except SSRFBlockedError as exc:
            if exc.code != "INVALID_IP_ADDRESS":
                raise

        try:
            entries = self._dns_resolver(hostname, port)
        except OSError as exc:
            raise SSRFBlockedError(
                "DNS_RESOLUTION_FAILED", f"DNS resolution failed for {hostname}: {exc}"
            ) from exc

        if not entries:
            raise SSRFBlockedError("DNS_RESOLUTION_EMPTY", f"DNS returned no records for {hostname}")

        for entry in entries:
            ip_str = _extract_ip_string(entry)
            ip_obj = validate_ip_address(ip_str)
            ip_norm = str(ip_obj)
            if ip_norm not in resolved_ips:
                resolved_ips.append(ip_norm)

        return canonical, resolved_ips

    def fetch(self, url: str) -> FetchResult:
        """Fetch URL safely with redirect re-validation, Content-Type filtering, and byte streaming cap."""
        initial_canonical, initial_ips = self._validate_target(url)
        current_url = initial_canonical
        last_ips = initial_ips
        redirects_followed = 0

        timeout = httpx.Timeout(
            connect=self.policy.connect_timeout_sec,
            read=self.policy.read_timeout_sec,
            write=self.policy.connect_timeout_sec,
            pool=self.policy.connect_timeout_sec,
        )
        headers = {
            "Accept": "text/html,application/xhtml+xml,text/plain;q=0.9",
            "User-Agent": "aegis-rag-ingest/0.1 (Zero-Trust Gateway)",
        }

        with httpx.Client(
            follow_redirects=False,
            transport=self._transport,
            timeout=timeout,
        ) as client:
            for hop in range(self.policy.max_redirects + 1):
                validated_url, last_ips = self._validate_target(current_url)
                current_url = validated_url

                try:
                    with client.stream("GET", current_url, headers=headers) as resp:
                        if resp.status_code in REDIRECT_STATUS_CODES:
                            location = resp.headers.get("location", "").strip()
                            if not location:
                                raise RedirectLimitError(
                                    "REDIRECT_MISSING_LOCATION",
                                    f"Redirect {resp.status_code} missing Location header",
                                )
                            if hop >= self.policy.max_redirects:
                                raise RedirectLimitError(
                                    "MAX_REDIRECTS_EXCEEDED",
                                    f"Exceeded max_redirects={self.policy.max_redirects}",
                                )
                            next_raw = urllib.parse.urljoin(current_url, location)
                            next_canonical, _ = canonicalize_url(next_raw)
                            current_url = next_canonical
                            redirects_followed += 1
                            continue

                        if resp.status_code < 200 or resp.status_code >= 300:
                            raise NetworkGuardError(
                                "HTTP_STATUS_ERROR",
                                f"Upstream returned HTTP {resp.status_code}",
                            )

                        raw_ctype = resp.headers.get("content-type", "")
                        media_type = raw_ctype.split(";", 1)[0].strip().lower()
                        if media_type not in ALLOWED_CONTENT_TYPES:
                            raise UnsupportedContentTypeError(
                                "UNSUPPORTED_CONTENT_TYPE",
                                f"Unsupported Content-Type: {media_type or 'missing'}",
                            )

                        raw_len = resp.headers.get("content-length")
                        if raw_len is not None:
                            try:
                                advertised_len = int(raw_len.strip())
                            except ValueError:
                                advertised_len = -1
                            if advertised_len > self.policy.max_response_bytes:
                                raise ResponseTooLargeError(
                                    "RESPONSE_TOO_LARGE",
                                    f"Advertised Content-Length {advertised_len} exceeds {self.policy.max_response_bytes}",
                                )

                        chunks = bytearray()
                        for part in resp.iter_bytes():
                            chunks.extend(part)
                            if len(chunks) > self.policy.max_response_bytes:
                                raise ResponseTooLargeError(
                                    "RESPONSE_TOO_LARGE",
                                    f"Streamed response exceeded {self.policy.max_response_bytes} bytes",
                                )

                        encoding = resp.encoding or "utf-8"
                        body_text = bytes(chunks).decode(encoding, errors="replace")
                        return FetchResult(
                            source_url=url,
                            canonical_url=initial_canonical,
                            final_url=current_url,
                            status_code=resp.status_code,
                            content_type=media_type,
                            redirects_followed=redirects_followed,
                            resolved_ips=last_ips,
                            byte_length=len(chunks),
                            body_text=body_text,
                        )
                except httpx.TimeoutException as exc:
                    raise NetworkGuardError("FETCH_TIMEOUT", f"Request timed out: {exc}") from exc
                except httpx.HTTPError as exc:
                    raise NetworkGuardError("FETCH_HTTP_ERROR", f"HTTP transport error: {exc}") from exc

        raise RedirectLimitError(
            "MAX_REDIRECTS_EXCEEDED",
            f"Exceeded max_redirects={self.policy.max_redirects}",
        )
