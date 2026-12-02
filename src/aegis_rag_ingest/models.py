"""Strict Pydantic v2 data contracts for `aegis-rag-ingest` and Control Plane compatibility."""

from __future__ import annotations

from typing import Any, Literal

from pydantic import BaseModel, ConfigDict, Field, model_validator


class FetchResult(BaseModel):
    """Validated HTTP fetch output returned by `NetworkGuard`."""

    model_config = ConfigDict(extra="forbid")

    source_url: str
    canonical_url: str
    final_url: str
    status_code: int
    content_type: str
    redirects_followed: int = 0
    resolved_ips: list[str] = Field(default_factory=list)
    byte_length: int
    body_text: str


class SanitizationReport(BaseModel):
    """Deterministic DOM + Unicode decontamination metrics and structured Markdown."""

    model_config = ConfigDict(extra="forbid")

    raw_tokens_est: int = Field(..., ge=0)
    sanitized_tokens_est: int = Field(..., ge=0)
    tokens_saved: int = Field(..., ge=0)
    reduction_pct: float = Field(..., ge=0.0, le=100.0)
    stripped_executable_tags: int = Field(default=0, ge=0)
    stripped_comments: int = Field(default=0, ge=0)
    hidden_nodes_stripped: int = Field(default=0, ge=0)
    unicode_cf_stripped: int = Field(default=0, ge=0)
    unicode_tags_stripped: int = Field(default=0, ge=0)
    unicode_smuggling_stripped: int = Field(default=0, ge=0)
    sanitized_markdown: str
    extracted_hidden_payloads: list[str] = Field(default_factory=list)


class ChunkRecord(BaseModel):
    """Deterministic text chunk with reproducible SHA-256 `chunk_id`."""

    model_config = ConfigDict(extra="forbid")

    chunk_index: int = Field(..., ge=0)
    chunk_id: str
    text: str
    char_len: int = Field(..., ge=0)


class TaintScanResult(BaseModel):
    """Deterministic indirect prompt injection risk evaluation across document and chunks."""

    model_config = ConfigDict(extra="forbid")

    risk_score: int = Field(..., ge=0, le=100)
    matched_rules: list[str] = Field(default_factory=list)
    quarantined: bool
    excerpt: str = ""


class TaintedChunkEnvelope(BaseModel):
    """Immutable Biba LOW / UNTRUSTED_WEB envelope compatible with `aegis-action-firewall`."""

    model_config = ConfigDict(extra="forbid")

    chunk_id: str
    document_hash: str
    tenant_id: str
    source_url: str
    canonical_url: str
    ingested_at: str
    trust_level: Literal["UNTRUSTED_WEB"] = "UNTRUSTED_WEB"
    trust_classification: Literal["UNTRUSTED_WEB", "EXTERNAL_VERIFIED_CLEAN"] = "UNTRUSTED_WEB"
    biba_integrity: Literal["LOW"] = "LOW"
    can_authorize_mutation: Literal[False] = False
    semantic_verified_clean: bool = False
    semantic_gate_status: Literal["clean", "flagged", "skipped", "fail_closed"] = "skipped"
    semantic_gate_provider: str | None = None
    semantic_gate_score: float | None = None
    risk_score: int = Field(..., ge=0, le=100)
    text: str
    chunk_index: int = Field(default=0, ge=0)


class IngestRequest(BaseModel):
    """HTTP/MCP request contract for Zero-Trust URL ingestion."""

    model_config = ConfigDict(extra="forbid")

    tenant_id: str = Field(..., min_length=1, max_length=128)
    url: str = Field(..., min_length=1, max_length=4096)
    trace_id: str | None = Field(default=None, min_length=1, max_length=128)


class IngestResponse(BaseModel):
    """Structured gateway verdict including Biba envelopes or quarantine/block reason."""

    model_config = ConfigDict(extra="forbid")

    ok: bool
    trace_id: str
    tenant_id: str
    source_url: str
    canonical_url: str | None = None
    status: Literal["ACTIVE", "QUARANTINED", "BLOCKED_SSRF"]
    deduplicated: bool = False
    trust_classification: Literal[
        "UNTRUSTED_WEB",
        "EXTERNAL_VERIFIED_CLEAN",
        "UNTRUSTED_QUARANTINED",
    ] = "UNTRUSTED_WEB"
    biba_integrity: Literal["LOW"] = "LOW"
    can_authorize_mutation: Literal[False] = False
    semantic_verified_clean: bool = False
    semantic_gate_status: Literal["clean", "flagged", "skipped", "fail_closed"] = "skipped"
    semantic_gate_provider: str | None = None
    semantic_gate_score: float | None = None
    semantic_gate_reason: str | None = None
    document_hash: str | None = None
    risk_score: int = 0
    matched_rules: list[str] = Field(default_factory=list)
    quarantine_id: str | None = None
    blocked_reason: str | None = None
    raw_tokens_est: int = 0
    sanitized_tokens_est: int = 0
    tokens_saved: int = 0
    reduction_pct: float = 0.0
    hidden_nodes_stripped: int = 0
    unicode_smuggling_stripped: int = 0
    chunks: list[TaintedChunkEnvelope] = Field(default_factory=list)


class RevokeRequest(BaseModel):
    """Kill-switch request targeting a canonical URL and/or document SHA-256 hash."""

    model_config = ConfigDict(extra="forbid")

    tenant_id: str = Field(..., min_length=1, max_length=128)
    canonical_url: str | None = None
    document_hash: str | None = None
    reason: str = Field(default="compromised_source", min_length=1, max_length=256)
    trace_id: str | None = Field(default=None, min_length=1, max_length=128)

    @model_validator(mode="after")
    def _ensure_target(self) -> RevokeRequest:
        if not (self.canonical_url and self.canonical_url.strip()) and not (
            self.document_hash and self.document_hash.strip()
        ):
            raise ValueError("Provide at least one of 'canonical_url' or 'document_hash'")
        return self


class RevocationManifest(BaseModel):
    """HMAC-SHA256 signed purge manifest proving atomic SQLite WAL + vector deletion."""

    model_config = ConfigDict(extra="forbid")

    manifest_id: str
    trace_id: str
    tenant_id: str
    canonical_url: str | None = None
    document_hash: str | None = None
    reason: str
    document_hashes_revoked: list[str] = Field(default_factory=list)
    chunk_ids: list[str] = Field(default_factory=list)
    purged_count: int = Field(..., ge=0)
    timestamp: str
    signature_alg: Literal["HMAC-SHA256"] = "HMAC-SHA256"
    signature: str


class QuarantineDecisionRequest(BaseModel):
    """Human operator HITL decision for a quarantined web document."""

    model_config = ConfigDict(extra="forbid")

    decision: Literal["APPROVE", "REJECT"]
    reviewed_by: str = Field(..., min_length=1, max_length=128)
    note: str = Field(default="", max_length=500)


class QuarantineItem(BaseModel):
    """Queued quarantined document waiting for HITL review."""

    model_config = ConfigDict(extra="forbid")

    quarantine_id: str
    trace_id: str
    tenant_id: str
    canonical_url: str
    document_hash: str
    risk_score: int
    matched_rules: list[str]
    excerpt: str
    status: str
    reviewed_by: str | None = None
    reviewed_at: str | None = None
    created_at: str


class TelemetryEventRecord(BaseModel):
    """Control-Plane compatible telemetry row stored in `telemetry_events`."""

    model_config = ConfigDict(extra="forbid")

    event_id: int
    trace_id: str
    tenant_id: str
    component: str
    stage: str
    latency_ms: float
    tokens_used: int
    tokens_saved: int
    status: str
    metadata: dict[str, Any]
    created_at: str


class AuditReceipt(BaseModel):
    """Full auditable trace joining telemetry events, document records, chunks, and quarantine."""

    model_config = ConfigDict(extra="forbid")

    trace_id: str
    telemetry_events: list[TelemetryEventRecord]
    documents: list[dict[str, Any]]
    chunks: list[dict[str, Any]]
    quarantine_items: list[dict[str, Any]]
