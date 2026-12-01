"""Lightweight MCP tool wrapper exposing Biba-sealed `safe_ingest_url`, `revoke_web_source`, and `list_rag_quarantine`."""

from __future__ import annotations

import argparse
import logging
import os
import sys
from typing import Any

from mcp.server.mcpserver import MCPServer

from aegis_rag_ingest.env_loader import load_local_env, resolve_rag_paths
from aegis_rag_ingest.lineage_store import LineageStore
from aegis_rag_ingest.pipeline import IngestPipeline
from aegis_rag_ingest.policy import load_ingest_policy
from aegis_rag_ingest.vault_notifier import (
    LocalSqliteVaultTaintFallback,
    VaultBibaNotifier,
)

_UNTRUSTED_BIBA_CONTEXT: dict[str, Any] = {
    "trust_level": "UNTRUSTED_WEB",
    "biba_integrity": "LOW",
    "can_authorize_mutation": False,
}


def _build_default_pipeline() -> IngestPipeline:
    """Build default pipeline using local env auto-load and HTTP/SQLite Vault Biba fallback."""
    load_local_env()
    policy_path, db_path, vault_ledger_path = resolve_rag_paths()
    policy = load_ingest_policy(policy_path)
    store = LineageStore(db_path)

    s2s_secret = (os.getenv("AEGIS_S2S_SIGNING_SECRET") or "").strip()
    vault_url = (os.getenv("AEGIS_VAULT_TAINT_URL") or policy.vault_taint_url or "").strip()

    vault_notifier: Any = None
    if vault_url and s2s_secret:
        vault_notifier = VaultBibaNotifier(
            vault_base_url=vault_url,
            s2s_signing_secret=s2s_secret,
            node_id=policy.vault_node_id,
        )
    elif s2s_secret and vault_ledger_path.is_file():
        vault_notifier = LocalSqliteVaultTaintFallback(
            vault_db_path=vault_ledger_path,
            s2s_signing_secret=s2s_secret,
            node_id=policy.vault_node_id,
        )

    return IngestPipeline(policy=policy, store=store, vault_notifier=vault_notifier)


def safe_ingest_url(
    tenant_id: str,
    url: str,
    trace_id: str | None = None,
    *,
    pipeline: IngestPipeline | None = None,
) -> dict[str, Any]:
    """Safely fetch, sanitize, taint-scan, and seal a web URL into UNTRUSTED_WEB Biba envelopes."""
    active = pipeline or _build_default_pipeline()
    res = active.ingest_url(tenant_id=tenant_id, url=url, trace_id=trace_id)
    payload = res.model_dump(mode="json")
    payload["trust_context"] = dict(_UNTRUSTED_BIBA_CONTEXT)
    return payload


def revoke_web_source(
    tenant_id: str,
    canonical_url: str | None = None,
    document_hash: str | None = None,
    reason: str = "compromised_source",
    trace_id: str | None = None,
    *,
    pipeline: IngestPipeline | None = None,
) -> dict[str, Any]:
    """Execute atomic SQLite WAL + vector purge kill-switch and return signed RevocationManifest."""
    active = pipeline or _build_default_pipeline()
    manifest = active.revoke_source(
        tenant_id=tenant_id,
        canonical_url=canonical_url,
        document_hash=document_hash,
        reason=reason,
        trace_id=trace_id,
    )
    return {"ok": True, "manifest": manifest.model_dump(mode="json")}


def list_rag_quarantine(
    status: str | None = "PENDING",
    tenant_id: str | None = None,
    *,
    pipeline: IngestPipeline | None = None,
) -> dict[str, Any]:
    """List quarantined RAG ingestion items filtered by status (`PENDING`, `APPROVED`, `REJECTED`, `ALL`) and tenant."""
    active = pipeline or _build_default_pipeline()
    items = active.store.list_quarantine(status=status, tenant_id=tenant_id)
    return {
        "ok": True,
        "count": len(items),
        "items": [item.model_dump(mode="json") for item in items],
    }


def create_mcp_server(pipeline: IngestPipeline | None = None) -> MCPServer:
    """Create MCPServer registering `safe_ingest_url`, `revoke_web_source`, and `list_rag_quarantine`."""
    mcp = MCPServer("aegis-rag-ingest")
    holder: list[IngestPipeline | None] = [pipeline]

    def _get_pipeline() -> IngestPipeline:
        if holder[0] is None:
            holder[0] = _build_default_pipeline()
        return holder[0]

    @mcp.tool(name="safe_ingest_url")
    def tool_safe_ingest_url(
        tenant_id: str,
        url: str,
        trace_id: str | None = None,
    ) -> dict[str, Any]:
        """Ingest external web URL through Anti-SSRF, DOM/Unicode sanitizer & Biba LOW envelope."""
        return safe_ingest_url(tenant_id, url, trace_id=trace_id, pipeline=_get_pipeline())

    @mcp.tool(name="revoke_web_source")
    def tool_revoke_web_source(
        tenant_id: str,
        canonical_url: str | None = None,
        document_hash: str | None = None,
        reason: str = "compromised_source",
        trace_id: str | None = None,
    ) -> dict[str, Any]:
        """Atomically revoke all chunks from a source URL or hash and emit signed purge manifest."""
        return revoke_web_source(
            tenant_id,
            canonical_url=canonical_url,
            document_hash=document_hash,
            reason=reason,
            trace_id=trace_id,
            pipeline=_get_pipeline(),
        )

    @mcp.tool(name="list_rag_quarantine")
    def tool_list_rag_quarantine(
        status: str | None = "PENDING",
        tenant_id: str | None = None,
    ) -> dict[str, Any]:
        """List RAG ingestion quarantine queue entries filtered by status and tenant."""
        return list_rag_quarantine(
            status=status,
            tenant_id=tenant_id,
            pipeline=_get_pipeline(),
        )

    return mcp


def build_arg_parser() -> argparse.ArgumentParser:
    """Build CLI argument parser defaulting to stdio MCP transport."""
    parser = argparse.ArgumentParser(
        prog="aegis-rag-ingest-mcp",
        description="Zero-Trust Web-to-RAG MCP Server",
    )
    parser.add_argument(
        "--transport",
        choices=["stdio", "sse", "streamable-http"],
        default="stdio",
        help="MCP transport mode (default: stdio)",
    )
    return parser


def main(argv: list[str] | None = None) -> None:
    """CLI entrypoint launching the `aegis-rag-ingest` MCPServer."""
    logging.basicConfig(level=logging.INFO, stream=sys.stderr, force=True)
    args = build_arg_parser().parse_args(argv)
    mcp = create_mcp_server()
    mcp.run(transport=args.transport)


if __name__ == "__main__":
    main()
