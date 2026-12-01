"""Decoupled `VectorPurgePort`, in-memory adapter, and signed atomic kill-switch revocation."""

from __future__ import annotations

import hashlib
import hmac
import json
import os
import secrets
import threading
from typing import Protocol, runtime_checkable
import uuid

from aegis_rag_ingest.lineage_store import LineageStore
from aegis_rag_ingest.models import RevocationManifest, TaintedChunkEnvelope
from aegis_rag_ingest.network_guard import NetworkGuardError, canonicalize_url


@runtime_checkable
class VectorPurgePort(Protocol):
    """Zero-dependency hexagonal port for purging revoked chunks from any vector backend."""

    def delete_chunks(self, tenant_id: str, chunk_ids: list[str]) -> int:
        """Delete all matching `chunk_ids` belonging to `tenant_id` and return purged count."""
        ...


class InMemoryVectorPurgeAdapter:
    """Thread-safe in-memory chunk store implementing `VectorPurgePort` for V1 & tests."""

    def __init__(self) -> None:
        self._lock = threading.RLock()
        self._store: dict[str, dict[str, TaintedChunkEnvelope]] = {}

    def upsert_chunks(self, tenant_id: str, envelopes: list[TaintedChunkEnvelope]) -> int:
        """Insert or update Biba-sealed chunks in tenant partition."""
        with self._lock:
            bucket = self._store.setdefault(tenant_id, {})
            for env in envelopes:
                bucket[env.chunk_id] = env
            return len(envelopes)

    def delete_chunks(self, tenant_id: str, chunk_ids: list[str]) -> int:
        """Delete revoked chunks for a tenant and return exact removed count."""
        with self._lock:
            bucket = self._store.get(tenant_id)
            if not bucket:
                return 0
            deleted = 0
            for cid in chunk_ids:
                if bucket.pop(cid, None) is not None:
                    deleted += 1
            return deleted

    def list_chunk_ids(self, tenant_id: str) -> list[str]:
        """List currently live chunk IDs retained for a tenant."""
        with self._lock:
            return sorted(self._store.get(tenant_id, {}).keys())

    def get_chunk(self, tenant_id: str, chunk_id: str) -> TaintedChunkEnvelope | None:
        """Fetch an active envelope from the in-memory index if present."""
        with self._lock:
            return self._store.get(tenant_id, {}).get(chunk_id)

    def count(self, tenant_id: str) -> int:
        """Return count of stored chunks for a tenant."""
        with self._lock:
            return len(self._store.get(tenant_id, {}))


def _canonical_manifest_bytes(payload: dict[str, object]) -> bytes:
    return json.dumps(payload, sort_keys=True, separators=(",", ":")).encode("utf-8")


class RevocationService:
    """Atomic source revocation orchestrating SQLite tombstones, vector purge, and HMAC proofs."""

    def __init__(
        self,
        store: LineageStore,
        vector_purge: VectorPurgePort,
        *,
        signing_secret: str | None = None,
    ) -> None:
        self.store = store
        self.vector_purge = vector_purge
        raw_secret = (signing_secret or os.getenv("AEGIS_SIGNING_SECRET") or "").strip()
        if not raw_secret:
            raw_secret = secrets.token_hex(32)
        self._secret_bytes = raw_secret.encode("utf-8")

    def _sign_payload(self, payload: dict[str, object]) -> str:
        return hmac.new(
            self._secret_bytes, _canonical_manifest_bytes(payload), hashlib.sha256
        ).hexdigest()

    def verify_manifest_signature(self, manifest: RevocationManifest) -> bool:
        """Verify HMAC-SHA256 integrity of a previously issued `RevocationManifest`."""
        payload: dict[str, object] = {
            "manifest_id": manifest.manifest_id,
            "trace_id": manifest.trace_id,
            "tenant_id": manifest.tenant_id,
            "canonical_url": manifest.canonical_url,
            "document_hash": manifest.document_hash,
            "reason": manifest.reason,
            "document_hashes_revoked": manifest.document_hashes_revoked,
            "chunk_ids": manifest.chunk_ids,
            "purged_count": manifest.purged_count,
            "timestamp": manifest.timestamp,
        }
        expected = self._sign_payload(payload)
        return hmac.compare_digest(expected, manifest.signature)

    def revoke_source(
        self,
        tenant_id: str,
        canonical_url: str | None = None,
        document_hash: str | None = None,
        reason: str = "compromised_source",
        trace_id: str | None = None,
    ) -> RevocationManifest:
        """Atomically tombstone documents/chunks as REVOKED, purge vectors, and sign manifest."""
        cleaned_url = canonical_url.strip() if canonical_url else None
        if cleaned_url and cleaned_url.lower().startswith(("http://", "https://")):
            try:
                cleaned_url, _ = canonicalize_url(cleaned_url)
            except NetworkGuardError:
                pass
        cleaned_hash = document_hash.strip().lower() if document_hash else None
        if not cleaned_url and not cleaned_hash:
            raise ValueError("Provide at least one of canonical_url or document_hash")

        manifest_id = f"rev-{uuid.uuid4().hex[:20]}"
        resolved_trace = trace_id or f"trc-{uuid.uuid4().hex[:16]}"

        doc_hashes, chunk_ids, purged_count, revoked_at = self.store.atomic_revoke_source(
            trace_id=resolved_trace,
            tenant_id=tenant_id,
            canonical_url=cleaned_url,
            document_hash=cleaned_hash,
            reason=reason,
            purge_fn=self.vector_purge.delete_chunks,
            manifest_id=manifest_id,
        )

        unsigned_payload: dict[str, object] = {
            "manifest_id": manifest_id,
            "trace_id": resolved_trace,
            "tenant_id": tenant_id,
            "canonical_url": cleaned_url,
            "document_hash": cleaned_hash,
            "reason": reason,
            "document_hashes_revoked": doc_hashes,
            "chunk_ids": chunk_ids,
            "purged_count": purged_count,
            "timestamp": revoked_at,
        }
        signature = self._sign_payload(unsigned_payload)
        return RevocationManifest(
            manifest_id=manifest_id,
            trace_id=resolved_trace,
            tenant_id=tenant_id,
            canonical_url=cleaned_url,
            document_hash=cleaned_hash,
            reason=reason,
            document_hashes_revoked=doc_hashes,
            chunk_ids=chunk_ids,
            purged_count=purged_count,
            timestamp=revoked_at,
            signature=signature,
        )
