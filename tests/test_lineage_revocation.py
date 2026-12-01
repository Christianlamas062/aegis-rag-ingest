"""SQLite WAL lineage, deterministic SHA-256 idempotency, VectorPurgePort & signed manifests."""

from __future__ import annotations

from pathlib import Path

import httpx

from aegis_rag_ingest.lineage_store import LineageStore
from aegis_rag_ingest.pipeline import IngestPipeline
from aegis_rag_ingest.policy import IngestPolicy
from aegis_rag_ingest.revocation import InMemoryVectorPurgeAdapter, VectorPurgePort


def test_lineage_wal_idempotency_and_atomic_kill_switch(tmp_path: Path) -> None:
    db_path = tmp_path / "rag_ingest_ledger.db"
    html = (
        "<html><body><main>"
        "<h1>Zero-Trust Agent Architecture</h1>"
        "<p>Paragraph one describes deterministic AST parsing and immutable logs.</p>"
        "<p>Paragraph two describes Biba taint propagation across external tool reads.</p>"
        "</main></body></html>"
    )

    def handler(request: httpx.Request) -> httpx.Response:
        return httpx.Response(
            200,
            headers={"Content-Type": "text/html"},
            text=html,
        )

    store = LineageStore(db_path)
    assert store.get_journal_mode() == "wal"

    purge_adapter = InMemoryVectorPurgeAdapter()
    assert isinstance(purge_adapter, VectorPurgePort)

    pipeline = IngestPipeline(
        policy=IngestPolicy(chunk_size_chars=120, chunk_overlap_chars=20),
        store=store,
        vector_purge=purge_adapter,
        dns_resolver=lambda h, p: ["93.184.216.34"],
        transport=httpx.MockTransport(handler),
        signing_secret="test-signing-secret-key-32-bytes",
    )

    # First ingestion produces ACTIVE Biba-sealed chunks
    res1 = pipeline.ingest_url(
        tenant_id="tenant-alpha",
        url="https://docs.example.org/arch?utm_source=newsletter#top",
        trace_id="trace-ingest-1",
    )
    assert res1.ok is True
    assert res1.status == "ACTIVE"
    assert res1.deduplicated is False
    assert res1.document_hash is not None
    assert len(res1.chunks) >= 2
    assert purge_adapter.count("tenant-alpha") == len(res1.chunks)

    for env in res1.chunks:
        assert env.trust_level == "UNTRUSTED_WEB"
        assert env.biba_integrity == "LOW"
        assert env.can_authorize_mutation is False

    # Repeat ingest of identical canonical content skips re-chunking cleanly
    res2 = pipeline.ingest_url(
        tenant_id="tenant-alpha",
        url="https://docs.example.org/arch",
        trace_id="trace-ingest-2",
    )
    assert res2.ok is True
    assert res2.status == "ACTIVE"
    assert res2.deduplicated is True
    assert res2.document_hash == res1.document_hash
    assert res2.chunks == []

    # Atomic kill-switch tombstones documents/chunks and purges vector store
    manifest = pipeline.revoke_source(
        tenant_id="tenant-alpha",
        canonical_url="https://docs.example.org/arch?utm_campaign=old",
        reason="upstream_compromised",
        trace_id="trace-revoke-1",
    )
    assert manifest.purged_count == len(res1.chunks)
    assert len(manifest.chunk_ids) == len(res1.chunks)
    assert purge_adapter.count("tenant-alpha") == 0
    assert pipeline.revocation_service.verify_manifest_signature(manifest) is True

    # Tamper detection on RevocationManifest
    tampered = manifest.model_copy(update={"purged_count": 999})
    assert pipeline.revocation_service.verify_manifest_signature(tampered) is False

    receipt = store.get_audit_receipt("trace-revoke-1")
    assert receipt is not None
    assert receipt.documents[0]["status"] == "REVOKED"
    assert receipt.documents[0]["revoked_at"] is not None
    assert all(ch["status"] == "REVOKED" for ch in receipt.chunks)
