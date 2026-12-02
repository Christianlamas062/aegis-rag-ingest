"""Public exports for `aegis-rag-ingest` Zero-Trust Web-to-RAG Ingestion Gateway."""

from __future__ import annotations

from typing import Any

from aegis_rag_ingest.chunker import chunk_markdown, compute_chunk_id, compute_document_hash
from aegis_rag_ingest.lineage_store import LineageStore
from aegis_rag_ingest.models import (
    AuditReceipt,
    ChunkRecord,
    FetchResult,
    IngestRequest,
    IngestResponse,
    QuarantineDecisionRequest,
    QuarantineItem,
    RevocationManifest,
    RevokeRequest,
    SanitizationReport,
    TaintedChunkEnvelope,
    TaintScanResult,
    TelemetryEventRecord,
)
from aegis_rag_ingest.network_guard import (
    InvalidUrlError,
    NetworkGuard,
    NetworkGuardError,
    RedirectLimitError,
    ResponseTooLargeError,
    SSRFBlockedError,
    UnsupportedContentTypeError,
    canonicalize_url,
    validate_ip_address,
)
from aegis_rag_ingest.pipeline import IngestPipeline
from aegis_rag_ingest.policy import IngestPolicy, load_ingest_policy
from aegis_rag_ingest.revocation import (
    InMemoryVectorPurgeAdapter,
    RevocationService,
    VectorPurgePort,
)
from aegis_rag_ingest.sanitizer import sanitize_html
from aegis_rag_ingest.semantic_gate import (
    InolaCordonVerifier,
    SemanticVerdict,
    SemanticVerifier,
    apply_semantic_threshold,
)
from aegis_rag_ingest.taint_scanner import (
    scan_chunk_text,
    scan_document_and_chunks,
    seal_biba_envelope,
)

__all__ = [
    "AuditReceipt",
    "ChunkRecord",
    "FetchResult",
    "InMemoryVectorPurgeAdapter",
    "IngestPipeline",
    "IngestPolicy",
    "IngestRequest",
    "IngestResponse",
    "InolaCordonVerifier",
    "InvalidUrlError",
    "LineageStore",
    "NetworkGuard",
    "NetworkGuardError",
    "QuarantineDecisionRequest",
    "QuarantineItem",
    "RedirectLimitError",
    "ResponseTooLargeError",
    "RevocationManifest",
    "RevocationService",
    "RevokeRequest",
    "SSRFBlockedError",
    "SanitizationReport",
    "SemanticVerdict",
    "SemanticVerifier",
    "TaintScanResult",
    "TaintedChunkEnvelope",
    "TelemetryEventRecord",
    "UnsupportedContentTypeError",
    "VectorPurgePort",
    "apply_semantic_threshold",
    "canonicalize_url",
    "chunk_markdown",
    "compute_chunk_id",
    "compute_document_hash",
    "create_app",
    "create_mcp_server",
    "load_ingest_policy",
    "sanitize_html",
    "scan_chunk_text",
    "scan_document_and_chunks",
    "seal_biba_envelope",
    "validate_ip_address",
]


def __getattr__(name: str) -> Any:
    """Lazy-export FastAPI and MCP servers to avoid `python -m` runpy double-import warnings."""
    if name == "create_app":
        from aegis_rag_ingest.api import create_app

        return create_app
    if name == "create_mcp_server":
        from aegis_rag_ingest.mcp_server import create_mcp_server

        return create_mcp_server
    raise AttributeError(f"module {__name__!r} has no attribute {name!r}")
