"""Optional, fail-closed Gate 4 semantic prompt-injection verifier (stdlib-only HTTP/JSON)."""

from __future__ import annotations

from dataclasses import dataclass
import json
import logging
import math
import os
import socket
import ssl
from typing import Any, Literal, Protocol, runtime_checkable
import urllib.error
import urllib.parse
import urllib.request

logger = logging.getLogger(__name__)

SemanticStatus = Literal["clean", "flagged", "skipped", "fail_closed"]

DEFAULT_INOLA_API_URL = "https://api.inola.ai/v1/infer"
DEFAULT_INOLA_INFER_PATH = "/v1/infer"
DEFAULT_MAX_RESPONSE_BYTES = 65_536
DEFAULT_MAX_INPUT_CHARS = 32_768
_LOOPBACK_HOSTS = frozenset({"127.0.0.1", "localhost", "::1"})


@dataclass(frozen=True, slots=True)
class SemanticVerdict:
    """Immutable Gate 4 verdict; never carries raw credentials or untrusted document bodies."""

    flagged: bool
    score: float | None
    provider: str
    status: SemanticStatus
    reason: str | None = None
    audit_code: str | None = None


@runtime_checkable
class SemanticVerifier(Protocol):
    """Extensible protocol for optional Gate 4 semantic injection detectors."""

    provider_name: str

    def verify(self, text: str, *, timeout_seconds: float = 3.0) -> SemanticVerdict:
        """Evaluate sanitized text and return a fail-closed `SemanticVerdict`."""


def apply_semantic_threshold(
    verdict: SemanticVerdict,
    threshold: float | None,
) -> SemanticVerdict:
    """Apply optional policy score threshold without altering `skipped` or `fail_closed` states."""
    if verdict.status not in ("clean", "flagged"):
        return verdict
    if threshold is None or verdict.score is None:
        return verdict
    if verdict.flagged or verdict.score >= threshold:
        return SemanticVerdict(
            flagged=True,
            score=verdict.score,
            provider=verdict.provider,
            status="flagged",
            reason=verdict.reason or "score_threshold_exceeded",
            audit_code=verdict.audit_code,
        )
    return verdict


def _fail_closed(
    *,
    provider: str,
    audit_code: str,
    reason: str,
) -> SemanticVerdict:
    logger.warning(
        "Gate 4 semantic verifier failed closed: provider=%s audit_code=%s reason=%s",
        provider,
        audit_code,
        reason,
    )
    return SemanticVerdict(
        flagged=False,
        score=None,
        provider=provider,
        status="fail_closed",
        reason=reason,
        audit_code=audit_code,
    )


def _is_timeout_error(exc: BaseException) -> bool:
    if isinstance(exc, (TimeoutError, socket.timeout)):
        return True
    if isinstance(exc, urllib.error.URLError):
        reason = getattr(exc, "reason", None)
        if isinstance(reason, (TimeoutError, socket.timeout)):
            return True
        if "timed out" in str(reason or exc).lower():
            return True
    return "timed out" in str(exc).lower()


def _resolve_endpoint_url(
    raw_url: str,
    *,
    infer_path: str,
    allow_insecure_http_for_tests: bool,
) -> tuple[str | None, str | None]:
    candidate = (raw_url or "").strip()
    if not candidate:
        return None, "empty_url"

    parsed = urllib.parse.urlsplit(candidate)
    if parsed.username is not None or parsed.password is not None:
        return None, "embedded_credentials_forbidden"

    scheme = (parsed.scheme or "").lower()
    host = (parsed.hostname or "").strip("[]").lower()
    if not host:
        return None, "missing_host"

    if scheme == "https":
        pass
    elif scheme == "http" and allow_insecure_http_for_tests and host in _LOOPBACK_HOSTS:
        pass
    else:
        return None, "insecure_url"

    path = parsed.path or ""
    if path in ("", "/"):
        normalized_infer = "/" + infer_path.lstrip("/") if infer_path else DEFAULT_INOLA_INFER_PATH
        resolved_path = normalized_infer
    else:
        resolved_path = path

    resolved = urllib.parse.urlunsplit((scheme, parsed.netloc, resolved_path, parsed.query, ""))
    return resolved, None


def _parse_inola_payload(data: Any, *, provider: str) -> SemanticVerdict:
    if not isinstance(data, dict):
        return _fail_closed(
            provider=provider,
            audit_code="GATE4_FAIL_CLOSED_INVALID_RESPONSE",
            reason="invalid_response",
        )

    if data.get("judged") is False:
        return _fail_closed(
            provider=provider,
            audit_code="GATE4_FAIL_CLOSED_INVALID_RESPONSE",
            reason="unjudged_response",
        )

    answer: dict[str, Any]
    output = data.get("output")
    if isinstance(output, dict) and isinstance(output.get("answers"), dict):
        inj = output["answers"].get("injection")
        if not isinstance(inj, dict):
            return _fail_closed(
                provider=provider,
                audit_code="GATE4_FAIL_CLOSED_INVALID_RESPONSE",
                reason="invalid_response",
            )
        answer = inj
    else:
        answer = data

    verdict_val = answer.get("verdict")
    if type(verdict_val) is not bool:
        return _fail_closed(
            provider=provider,
            audit_code="GATE4_FAIL_CLOSED_INVALID_RESPONSE",
            reason="invalid_verdict_type",
        )

    score_val: float | None = None
    if "noul" in answer and answer["noul"] is not None:
        raw_noul = answer["noul"]
        if isinstance(raw_noul, bool) or not isinstance(raw_noul, (int, float)):
            return _fail_closed(
                provider=provider,
                audit_code="GATE4_FAIL_CLOSED_INVALID_RESPONSE",
                reason="invalid_score_type",
            )
        parsed_score = float(raw_noul)
        if not math.isfinite(parsed_score):
            return _fail_closed(
                provider=provider,
                audit_code="GATE4_FAIL_CLOSED_INVALID_RESPONSE",
                reason="non_finite_score",
            )
        score_val = parsed_score

    return SemanticVerdict(
        flagged=verdict_val,
        score=score_val,
        provider=provider,
        status="flagged" if verdict_val else "clean",
        reason="semantic_injection_detected" if verdict_val else None,
        audit_code=None,
    )


class InolaCordonVerifier:
    """Stdlib-only HTTPS client for Inola Cordon mini (`POST /v1/infer`) with fail-closed limits."""

    def __init__(
        self,
        *,
        api_url: str | None = None,
        infer_path: str = DEFAULT_INOLA_INFER_PATH,
        model: str = "cordon-mini",
        model_version: str | None = None,
        api_key_env: str = "INOLA_API_KEY",
        api_url_env: str = "INOLA_API_URL",
        timeout_seconds: float = 3.0,
        max_response_bytes: int = DEFAULT_MAX_RESPONSE_BYTES,
        max_input_chars: int = DEFAULT_MAX_INPUT_CHARS,
        allow_insecure_http_for_tests: bool = False,
    ) -> None:
        self.api_url = api_url
        self.infer_path = infer_path
        self.model = model
        self.model_version = model_version
        self.api_key_env = api_key_env
        self.api_url_env = api_url_env
        self.timeout_seconds = float(timeout_seconds)
        self.max_response_bytes = int(max_response_bytes)
        self.max_input_chars = int(max_input_chars)
        self.allow_insecure_http_for_tests = bool(allow_insecure_http_for_tests)
        self.provider_name = f"inola:{self.model}"

    def __repr__(self) -> str:
        return (
            f"InolaCordonVerifier(model={self.model!r}, api_key_env={self.api_key_env!r}, "
            f"timeout_seconds={self.timeout_seconds!r}, max_response_bytes={self.max_response_bytes!r})"
        )

    def verify(self, text: str, *, timeout_seconds: float | None = None) -> SemanticVerdict:
        """Call Inola inference endpoint fail-closed; reads API key dynamically at invocation time."""
        api_key = (os.getenv(self.api_key_env) or "").strip()
        if not api_key:
            return _fail_closed(
                provider=self.provider_name,
                audit_code="GATE4_FAIL_CLOSED_MISSING_API_KEY",
                reason="missing_api_key",
            )

        raw_url = self.api_url or os.getenv(self.api_url_env) or DEFAULT_INOLA_API_URL
        endpoint_url, url_err = _resolve_endpoint_url(
            raw_url,
            infer_path=self.infer_path,
            allow_insecure_http_for_tests=self.allow_insecure_http_for_tests,
        )
        if endpoint_url is None:
            return _fail_closed(
                provider=self.provider_name,
                audit_code="GATE4_FAIL_CLOSED_URL_POLICY",
                reason=url_err or "insecure_url",
            )

        effective_timeout = (
            float(timeout_seconds) if timeout_seconds is not None else self.timeout_seconds
        )
        if not math.isfinite(effective_timeout) or effective_timeout <= 0:
            effective_timeout = 3.0

        bounded_text = str(text or "")[: self.max_input_chars]
        payload: dict[str, Any] = {
            "model": self.model,
            "input": {"state": bounded_text},
        }
        if self.model_version:
            payload["version"] = self.model_version

        body_bytes = json.dumps(payload, ensure_ascii=False).encode("utf-8")
        headers = {
            "Authorization": f"Bearer {api_key}",
            "Content-Type": "application/json",
            "Accept": "application/json",
            "User-Agent": "aegis-rag-ingest-gate4",
        }
        req = urllib.request.Request(endpoint_url, data=body_bytes, headers=headers, method="POST")
        ssl_ctx = (
            ssl.create_default_context()
            if urllib.parse.urlsplit(endpoint_url).scheme == "https"
            else None
        )

        try:
            with urllib.request.urlopen(req, timeout=effective_timeout, context=ssl_ctx) as resp:
                raw_bytes = resp.read(self.max_response_bytes + 1)
                if len(raw_bytes) > self.max_response_bytes:
                    return _fail_closed(
                        provider=self.provider_name,
                        audit_code="GATE4_FAIL_CLOSED_INVALID_RESPONSE",
                        reason="response_too_large",
                    )
                parsed = json.loads(raw_bytes.decode("utf-8"))
        except urllib.error.HTTPError as exc:
            return _fail_closed(
                provider=self.provider_name,
                audit_code="GATE4_FAIL_CLOSED_HTTP",
                reason=f"http_{exc.code}",
            )
        except urllib.error.URLError as exc:
            if _is_timeout_error(exc):
                return _fail_closed(
                    provider=self.provider_name,
                    audit_code="GATE4_FAIL_CLOSED_TIMEOUT",
                    reason="timeout",
                )
            return _fail_closed(
                provider=self.provider_name,
                audit_code="GATE4_FAIL_CLOSED_HTTP",
                reason="network_error",
            )
        except (TimeoutError, socket.timeout):
            return _fail_closed(
                provider=self.provider_name,
                audit_code="GATE4_FAIL_CLOSED_TIMEOUT",
                reason="timeout",
            )
        except (json.JSONDecodeError, UnicodeDecodeError, ValueError):
            return _fail_closed(
                provider=self.provider_name,
                audit_code="GATE4_FAIL_CLOSED_INVALID_RESPONSE",
                reason="invalid_response",
            )
        except Exception:
            return _fail_closed(
                provider=self.provider_name,
                audit_code="GATE4_FAIL_CLOSED_ERROR",
                reason="unexpected_error",
            )

        return _parse_inola_payload(parsed, provider=self.provider_name)
