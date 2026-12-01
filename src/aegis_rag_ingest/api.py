"""FastAPI Zero-Trust Web-to-RAG Gateway exposing ingest, revoke, HITL quarantine & audit endpoints."""

from __future__ import annotations

import argparse
import os
from pathlib import Path
from typing import Any

from fastapi import FastAPI, HTTPException, Query, status
import uvicorn

from aegis_rag_ingest.lineage_store import LineageStore
from aegis_rag_ingest.models import (
    AuditReceipt,
    IngestRequest,
    IngestResponse,
    QuarantineDecisionRequest,
    QuarantineItem,
    RevocationManifest,
    RevokeRequest,
)
from aegis_rag_ingest.pipeline import IngestPipeline
from aegis_rag_ingest.policy import IngestPolicy, load_ingest_policy
from aegis_rag_ingest.vault_notifier import VaultBibaNotifier


def create_app(
    pipeline: IngestPipeline | None = None,
    *,
    policy: IngestPolicy | None = None,
    db_path: Path | None = None,
) -> FastAPI:
    """Create the `aegis-rag-ingest` FastAPI application."""
    if pipeline is None:
        env_policy_raw = (os.getenv("AEGIS_RAG_POLICY_PATH") or "").strip()
        env_db_raw = (os.getenv("AEGIS_RAG_DB_PATH") or "").strip()
        resolved_policy = policy or (
            load_ingest_policy(Path(env_policy_raw)) if env_policy_raw else load_ingest_policy()
        )
        resolved_store = (
            LineageStore(db_path)
            if db_path is not None
            else (LineageStore(Path(env_db_raw)) if env_db_raw else LineageStore())
        )
        vault_url = (
            os.getenv("AEGIS_VAULT_TAINT_URL") or resolved_policy.vault_taint_url or ""
        ).strip()
        s2s_secret = (os.getenv("AEGIS_S2S_SIGNING_SECRET") or "").strip()
        notifier = (
            VaultBibaNotifier(
                vault_base_url=vault_url,
                s2s_signing_secret=s2s_secret,
                node_id=resolved_policy.vault_node_id,
            )
            if (vault_url and s2s_secret)
            else None
        )
        active_pipeline = IngestPipeline(
            policy=resolved_policy,
            store=resolved_store,
            vault_notifier=notifier,
        )
    else:
        active_pipeline = pipeline

    app = FastAPI(
        title="Aegis RAG Ingest — Zero-Trust Web-to-RAG Gateway",
        version="0.1.0",
    )

    @app.get("/health")
    def health() -> dict[str, Any]:
        info = active_pipeline.store.get_health_counts()
        return {"ok": True, "service": "aegis-rag-ingest", **info}

    @app.post("/v1/ingest", response_model=IngestResponse)
    def ingest_endpoint(body: IngestRequest) -> IngestResponse:
        return active_pipeline.ingest_url(
            tenant_id=body.tenant_id,
            url=body.url,
            trace_id=body.trace_id,
        )

    @app.post("/v1/revoke", response_model=RevocationManifest)
    def revoke_endpoint(body: RevokeRequest) -> RevocationManifest:
        try:
            return active_pipeline.revoke_source(
                tenant_id=body.tenant_id,
                canonical_url=body.canonical_url,
                document_hash=body.document_hash,
                reason=body.reason,
                trace_id=body.trace_id,
            )
        except ValueError as exc:
            raise HTTPException(
                status_code=status.HTTP_422_UNPROCESSABLE_ENTITY,
                detail=str(exc),
            ) from None

    @app.get("/v1/quarantine")
    def list_quarantine_endpoint(
        status_filter: str | None = Query(default="PENDING", alias="status"),
        tenant_id: str | None = Query(default=None),
    ) -> dict[str, Any]:
        items: list[QuarantineItem] = active_pipeline.store.list_quarantine(
            status=status_filter,
            tenant_id=tenant_id,
        )
        return {
            "ok": True,
            "count": len(items),
            "items": [item.model_dump(mode="json") for item in items],
        }

    @app.post("/v1/quarantine/{quarantine_id}/decision", response_model=QuarantineItem)
    def decide_quarantine_endpoint(
        quarantine_id: str,
        body: QuarantineDecisionRequest,
    ) -> QuarantineItem:
        try:
            return active_pipeline.decide_quarantine(
                quarantine_id,
                decision=body.decision,
                reviewed_by=body.reviewed_by,
                note=body.note,
            )
        except KeyError as exc:
            raise HTTPException(
                status_code=status.HTTP_404_NOT_FOUND,
                detail=str(exc),
            ) from None
        except ValueError as exc:
            raise HTTPException(
                status_code=status.HTTP_409_CONFLICT,
                detail=str(exc),
            ) from None

    @app.get("/v1/audit/{trace_id}", response_model=AuditReceipt)
    def audit_trace_endpoint(trace_id: str) -> AuditReceipt:
        receipt = active_pipeline.store.get_audit_receipt(trace_id)
        if receipt is None:
            raise HTTPException(
                status_code=status.HTTP_404_NOT_FOUND,
                detail=f"No lineage or telemetry events found for trace_id={trace_id!r}",
            )
        return receipt

    return app


def build_arg_parser() -> argparse.ArgumentParser:
    """Build CLI parser for the FastAPI gateway."""
    parser = argparse.ArgumentParser(
        prog="aegis-rag-ingest-api",
        description="Zero-Trust Web-to-RAG Ingestion Gateway HTTP API",
    )
    parser.add_argument("--host", default="127.0.0.1", help="Bind host (default: 127.0.0.1)")
    parser.add_argument("--port", type=int, default=8080, help="Bind port (default: 8080)")
    return parser


def main(argv: list[str] | None = None) -> None:
    """CLI entrypoint starting uvicorn for `aegis-rag-ingest`."""
    args = build_arg_parser().parse_args(argv)
    uvicorn.run(create_app(), host=args.host, port=args.port)


if __name__ == "__main__":
    main()
