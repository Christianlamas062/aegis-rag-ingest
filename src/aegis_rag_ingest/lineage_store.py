"""Thread-safe SQLite WAL lineage, quarantine queue, and Control-Plane telemetry store."""

from __future__ import annotations

import contextlib
from datetime import datetime, timezone
import json
from pathlib import Path
import sqlite3
import threading
from typing import Any, Callable, Iterator
import uuid

from aegis_rag_ingest.models import (
    AuditReceipt,
    ChunkRecord,
    QuarantineItem,
    SanitizationReport,
    TaintScanResult,
    TelemetryEventRecord,
)

DEFAULT_DB_PATH = Path("data/rag_ingest_ledger.db")


def utc_now_iso() -> str:
    """Return canonical ISO-8601 UTC timestamp."""
    return datetime.now(timezone.utc).isoformat(timespec="milliseconds")


class LineageStore:
    """Deterministic SQLite WAL ledger tracking document lineage, HITL quarantine, and telemetry."""

    def __init__(self, db_path: str | Path = DEFAULT_DB_PATH) -> None:
        self.db_path = Path(db_path)
        self._lock = threading.RLock()
        self._init_schema()

    @contextlib.contextmanager
    def _connect(self) -> Iterator[sqlite3.Connection]:
        self.db_path.parent.mkdir(parents=True, exist_ok=True)
        conn = sqlite3.connect(str(self.db_path), timeout=5.0, isolation_level="DEFERRED")
        conn.row_factory = sqlite3.Row
        try:
            conn.execute("PRAGMA journal_mode = WAL;")
            conn.execute("PRAGMA synchronous = NORMAL;")
            conn.execute("PRAGMA busy_timeout = 5000;")
            conn.execute("PRAGMA foreign_keys = ON;")
            yield conn
            conn.commit()
        except Exception:
            conn.rollback()
            raise
        finally:
            conn.close()

    def _init_schema(self) -> None:
        with self._lock, self._connect() as conn:
            conn.executescript(
                """
                CREATE TABLE IF NOT EXISTS documents (
                    document_hash TEXT NOT NULL,
                    tenant_id TEXT NOT NULL,
                    canonical_url TEXT NOT NULL,
                    source_url TEXT NOT NULL,
                    status TEXT NOT NULL CHECK (status IN ('ACTIVE', 'QUARANTINED', 'REVOKED', 'BLOCKED_SSRF')),
                    risk_score INTEGER NOT NULL DEFAULT 0,
                    raw_tokens_est INTEGER NOT NULL DEFAULT 0,
                    sanitized_tokens_est INTEGER NOT NULL DEFAULT 0,
                    hidden_nodes_stripped INTEGER NOT NULL DEFAULT 0,
                    unicode_smuggling_stripped INTEGER NOT NULL DEFAULT 0,
                    ingested_at TEXT NOT NULL,
                    revoked_at TEXT,
                    PRIMARY KEY (tenant_id, canonical_url, document_hash)
                );

                CREATE TABLE IF NOT EXISTS chunks_lineage (
                    chunk_id TEXT PRIMARY KEY,
                    tenant_id TEXT NOT NULL,
                    canonical_url TEXT NOT NULL,
                    document_hash TEXT NOT NULL,
                    chunk_index INTEGER NOT NULL,
                    status TEXT NOT NULL CHECK (status IN ('ACTIVE', 'QUARANTINED', 'REVOKED')),
                    trust_level TEXT NOT NULL,
                    risk_score INTEGER NOT NULL,
                    created_at TEXT NOT NULL,
                    revoked_at TEXT,
                    FOREIGN KEY (tenant_id, canonical_url, document_hash)
                        REFERENCES documents (tenant_id, canonical_url, document_hash)
                        ON DELETE CASCADE
                );

                CREATE INDEX IF NOT EXISTS idx_chunks_tenant_url
                    ON chunks_lineage (tenant_id, canonical_url);
                CREATE INDEX IF NOT EXISTS idx_chunks_tenant_hash
                    ON chunks_lineage (tenant_id, document_hash);

                CREATE TABLE IF NOT EXISTS quarantine_queue (
                    quarantine_id TEXT PRIMARY KEY,
                    trace_id TEXT NOT NULL,
                    tenant_id TEXT NOT NULL,
                    canonical_url TEXT NOT NULL,
                    document_hash TEXT NOT NULL,
                    risk_score INTEGER NOT NULL,
                    matched_rules_json TEXT NOT NULL,
                    excerpt TEXT NOT NULL,
                    status TEXT NOT NULL CHECK (status IN ('PENDING', 'APPROVED', 'REJECTED')),
                    reviewed_by TEXT,
                    reviewed_at TEXT,
                    created_at TEXT NOT NULL,
                    FOREIGN KEY (tenant_id, canonical_url, document_hash)
                        REFERENCES documents (tenant_id, canonical_url, document_hash)
                        ON DELETE CASCADE
                );

                CREATE INDEX IF NOT EXISTS idx_quarantine_status
                    ON quarantine_queue (status, created_at DESC);

                CREATE TABLE IF NOT EXISTS telemetry_events (
                    event_id INTEGER PRIMARY KEY AUTOINCREMENT,
                    trace_id TEXT NOT NULL,
                    tenant_id TEXT NOT NULL,
                    component TEXT NOT NULL,
                    stage TEXT NOT NULL,
                    latency_ms REAL NOT NULL,
                    tokens_used INTEGER NOT NULL DEFAULT 0,
                    tokens_saved INTEGER NOT NULL DEFAULT 0,
                    status TEXT NOT NULL,
                    metadata_json TEXT NOT NULL,
                    created_at TEXT NOT NULL
                );

                CREATE INDEX IF NOT EXISTS idx_telemetry_trace
                    ON telemetry_events (trace_id, event_id);
                """
            )

    def get_journal_mode(self) -> str:
        """Return active SQLite journal mode (expects `wal`)."""
        with self._lock, self._connect() as conn:
            row = conn.execute("PRAGMA journal_mode;").fetchone()
            return str(row[0]).lower() if row is not None else "unknown"

    def get_active_document(
        self, tenant_id: str, canonical_url: str, document_hash: str
    ) -> dict[str, Any] | None:
        """Return existing ACTIVE document row for deterministic idempotency checks."""
        with self._lock, self._connect() as conn:
            row = conn.execute(
                """
                SELECT * FROM documents
                WHERE tenant_id = ? AND canonical_url = ? AND document_hash = ? AND status = 'ACTIVE'
                """,
                (tenant_id, canonical_url, document_hash),
            ).fetchone()
            return dict(row) if row is not None else None

    def persist_blocked_ssrf(
        self,
        *,
        trace_id: str,
        tenant_id: str,
        source_url: str,
        canonical_url: str,
        block_hash: str,
        reason: str,
        latency_ms: float,
    ) -> None:
        """Record BLOCKED_SSRF document tombstone and Control-Plane telemetry event."""
        now = utc_now_iso()
        with self._lock, self._connect() as conn:
            conn.execute(
                """
                INSERT INTO documents (
                    document_hash, tenant_id, canonical_url, source_url, status,
                    risk_score, raw_tokens_est, sanitized_tokens_est,
                    hidden_nodes_stripped, unicode_smuggling_stripped,
                    ingested_at, revoked_at
                ) VALUES (?, ?, ?, ?, 'BLOCKED_SSRF', 100, 0, 0, 0, 0, ?, NULL)
                ON CONFLICT (tenant_id, canonical_url, document_hash) DO UPDATE SET
                    source_url = excluded.source_url,
                    status = 'BLOCKED_SSRF',
                    ingested_at = excluded.ingested_at
                """,
                (block_hash, tenant_id, canonical_url, source_url, now),
            )
            self._insert_telemetry_row(
                conn,
                trace_id=trace_id,
                tenant_id=tenant_id,
                component="aegis-rag-ingest",
                stage="network_guard",
                latency_ms=latency_ms,
                tokens_used=0,
                tokens_saved=0,
                status="BLOCKED_SSRF",
                metadata={
                    "source_url": source_url,
                    "canonical_url": canonical_url,
                    "document_hash": block_hash,
                    "reason": reason,
                },
                created_at=now,
            )

    def persist_active_ingestion(
        self,
        *,
        trace_id: str,
        tenant_id: str,
        source_url: str,
        canonical_url: str,
        document_hash: str,
        report: SanitizationReport,
        scan: TaintScanResult,
        chunks: list[ChunkRecord],
        chunk_scores: dict[str, int],
        ingested_at: str,
        total_latency_ms: float,
    ) -> None:
        """Atomically persist ACTIVE document, chunk lineage rows, and ingestion telemetry."""
        with self._lock, self._connect() as conn:
            conn.execute(
                """
                INSERT INTO documents (
                    document_hash, tenant_id, canonical_url, source_url, status,
                    risk_score, raw_tokens_est, sanitized_tokens_est,
                    hidden_nodes_stripped, unicode_smuggling_stripped,
                    ingested_at, revoked_at
                ) VALUES (?, ?, ?, ?, 'ACTIVE', ?, ?, ?, ?, ?, ?, NULL)
                ON CONFLICT (tenant_id, canonical_url, document_hash) DO UPDATE SET
                    source_url = excluded.source_url,
                    status = 'ACTIVE',
                    risk_score = excluded.risk_score,
                    raw_tokens_est = excluded.raw_tokens_est,
                    sanitized_tokens_est = excluded.sanitized_tokens_est,
                    hidden_nodes_stripped = excluded.hidden_nodes_stripped,
                    unicode_smuggling_stripped = excluded.unicode_smuggling_stripped,
                    ingested_at = excluded.ingested_at,
                    revoked_at = NULL
                """,
                (
                    document_hash,
                    tenant_id,
                    canonical_url,
                    source_url,
                    scan.risk_score,
                    report.raw_tokens_est,
                    report.sanitized_tokens_est,
                    report.hidden_nodes_stripped,
                    report.unicode_smuggling_stripped,
                    ingested_at,
                ),
            )
            for ch in chunks:
                c_score = int(chunk_scores.get(ch.chunk_id, scan.risk_score))
                conn.execute(
                    """
                    INSERT INTO chunks_lineage (
                        chunk_id, tenant_id, canonical_url, document_hash,
                        chunk_index, status, trust_level, risk_score, created_at, revoked_at
                    ) VALUES (?, ?, ?, ?, ?, 'ACTIVE', 'UNTRUSTED_WEB', ?, ?, NULL)
                    ON CONFLICT (chunk_id) DO UPDATE SET
                        status = 'ACTIVE',
                        risk_score = excluded.risk_score,
                        revoked_at = NULL
                    """,
                    (
                        ch.chunk_id,
                        tenant_id,
                        canonical_url,
                        document_hash,
                        ch.chunk_index,
                        c_score,
                        ingested_at,
                    ),
                )

            self._insert_telemetry_row(
                conn,
                trace_id=trace_id,
                tenant_id=tenant_id,
                component="aegis-rag-ingest",
                stage="ingest_commit",
                latency_ms=total_latency_ms,
                tokens_used=report.sanitized_tokens_est,
                tokens_saved=report.tokens_saved,
                status="ACTIVE",
                metadata={
                    "canonical_url": canonical_url,
                    "document_hash": document_hash,
                    "chunk_count": len(chunks),
                    "risk_score": scan.risk_score,
                    "matched_rules": scan.matched_rules,
                },
                created_at=ingested_at,
            )

    def persist_quarantined_document(
        self,
        *,
        trace_id: str,
        tenant_id: str,
        source_url: str,
        canonical_url: str,
        document_hash: str,
        report: SanitizationReport,
        scan: TaintScanResult,
        chunks: list[ChunkRecord],
        chunk_scores: dict[str, int],
        ingested_at: str,
        total_latency_ms: float,
    ) -> str:
        """Persist QUARANTINED document + HITL queue entry without releasing active chunks."""
        quarantine_id = f"qtn-{uuid.uuid4().hex[:20]}"
        rules_json = json.dumps(scan.matched_rules)
        with self._lock, self._connect() as conn:
            conn.execute(
                """
                INSERT INTO documents (
                    document_hash, tenant_id, canonical_url, source_url, status,
                    risk_score, raw_tokens_est, sanitized_tokens_est,
                    hidden_nodes_stripped, unicode_smuggling_stripped,
                    ingested_at, revoked_at
                ) VALUES (?, ?, ?, ?, 'QUARANTINED', ?, ?, ?, ?, ?, ?, NULL)
                ON CONFLICT (tenant_id, canonical_url, document_hash) DO UPDATE SET
                    source_url = excluded.source_url,
                    status = 'QUARANTINED',
                    risk_score = excluded.risk_score,
                    raw_tokens_est = excluded.raw_tokens_est,
                    sanitized_tokens_est = excluded.sanitized_tokens_est,
                    hidden_nodes_stripped = excluded.hidden_nodes_stripped,
                    unicode_smuggling_stripped = excluded.unicode_smuggling_stripped,
                    ingested_at = excluded.ingested_at,
                    revoked_at = NULL
                """,
                (
                    document_hash,
                    tenant_id,
                    canonical_url,
                    source_url,
                    scan.risk_score,
                    report.raw_tokens_est,
                    report.sanitized_tokens_est,
                    report.hidden_nodes_stripped,
                    report.unicode_smuggling_stripped,
                    ingested_at,
                ),
            )
            for ch in chunks:
                c_score = int(chunk_scores.get(ch.chunk_id, scan.risk_score))
                conn.execute(
                    """
                    INSERT INTO chunks_lineage (
                        chunk_id, tenant_id, canonical_url, document_hash,
                        chunk_index, status, trust_level, risk_score, created_at, revoked_at
                    ) VALUES (?, ?, ?, ?, ?, 'QUARANTINED', 'UNTRUSTED_WEB', ?, ?, NULL)
                    ON CONFLICT (chunk_id) DO UPDATE SET
                        status = 'QUARANTINED',
                        risk_score = excluded.risk_score,
                        revoked_at = NULL
                    """,
                    (
                        ch.chunk_id,
                        tenant_id,
                        canonical_url,
                        document_hash,
                        ch.chunk_index,
                        c_score,
                        ingested_at,
                    ),
                )
            conn.execute(
                """
                INSERT INTO quarantine_queue (
                    quarantine_id, trace_id, tenant_id, canonical_url, document_hash,
                    risk_score, matched_rules_json, excerpt, status,
                    reviewed_by, reviewed_at, created_at
                ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, 'PENDING', NULL, NULL, ?)
                """,
                (
                    quarantine_id,
                    trace_id,
                    tenant_id,
                    canonical_url,
                    document_hash,
                    scan.risk_score,
                    rules_json,
                    scan.excerpt,
                    ingested_at,
                ),
            )
            self._insert_telemetry_row(
                conn,
                trace_id=trace_id,
                tenant_id=tenant_id,
                component="aegis-rag-ingest",
                stage="taint_quarantine",
                latency_ms=total_latency_ms,
                tokens_used=report.sanitized_tokens_est,
                tokens_saved=report.tokens_saved,
                status="QUARANTINED",
                metadata={
                    "quarantine_id": quarantine_id,
                    "canonical_url": canonical_url,
                    "document_hash": document_hash,
                    "risk_score": scan.risk_score,
                    "matched_rules": scan.matched_rules,
                },
                created_at=ingested_at,
            )
        return quarantine_id

    def list_quarantine(
        self, *, status: str | None = "PENDING", tenant_id: str | None = None
    ) -> list[QuarantineItem]:
        """List queued HITL quarantine records filtered optionally by status and tenant."""
        clauses: list[str] = []
        params: list[Any] = []
        if status is not None and status.strip() and status.strip().upper() != "ALL":
            clauses.append("status = ?")
            params.append(status.strip().upper())
        if tenant_id is not None and tenant_id.strip():
            clauses.append("tenant_id = ?")
            params.append(tenant_id.strip())
        where_sql = f"WHERE {' AND '.join(clauses)}" if clauses else ""

        with self._lock, self._connect() as conn:
            rows = conn.execute(
                f"SELECT * FROM quarantine_queue {where_sql} ORDER BY created_at DESC",
                params,
            ).fetchall()

        return [
            QuarantineItem(
                quarantine_id=str(r["quarantine_id"]),
                trace_id=str(r["trace_id"]),
                tenant_id=str(r["tenant_id"]),
                canonical_url=str(r["canonical_url"]),
                document_hash=str(r["document_hash"]),
                risk_score=int(r["risk_score"]),
                matched_rules=json.loads(str(r["matched_rules_json"] or "[]")),
                excerpt=str(r["excerpt"]),
                status=str(r["status"]),
                reviewed_by=str(r["reviewed_by"]) if r["reviewed_by"] is not None else None,
                reviewed_at=str(r["reviewed_at"]) if r["reviewed_at"] is not None else None,
                created_at=str(r["created_at"]),
            )
            for r in rows
        ]

    def decide_quarantine(
        self,
        quarantine_id: str,
        *,
        decision: str,
        reviewed_by: str,
        note: str = "",
        trace_id: str | None = None,
    ) -> QuarantineItem:
        """Transition a PENDING quarantine item to APPROVED or REJECTED atomically."""
        norm_decision = decision.strip().upper()
        if norm_decision not in {"APPROVE", "REJECT"}:
            raise ValueError(f"Unsupported quarantine decision: {decision!r}")
        target_q_status = "APPROVED" if norm_decision == "APPROVE" else "REJECTED"
        now = utc_now_iso()

        with self._lock, self._connect() as conn:
            row = conn.execute(
                "SELECT * FROM quarantine_queue WHERE quarantine_id = ?",
                (quarantine_id,),
            ).fetchone()
            if row is None:
                raise KeyError(f"Unknown quarantine_id: {quarantine_id!r}")
            current_status = str(row["status"])
            if current_status != "PENDING":
                raise ValueError(
                    f"Quarantine {quarantine_id} already decided with status {current_status}"
                )

            conn.execute(
                """
                UPDATE quarantine_queue
                SET status = ?, reviewed_by = ?, reviewed_at = ?
                WHERE quarantine_id = ? AND status = 'PENDING'
                """,
                (target_q_status, reviewed_by, now, quarantine_id),
            )

            tenant_id = str(row["tenant_id"])
            canonical_url = str(row["canonical_url"])
            document_hash = str(row["document_hash"])
            effective_trace = trace_id or str(row["trace_id"])

            if target_q_status == "APPROVED":
                conn.execute(
                    """
                    UPDATE documents
                    SET status = 'ACTIVE'
                    WHERE tenant_id = ? AND canonical_url = ? AND document_hash = ?
                    """,
                    (tenant_id, canonical_url, document_hash),
                )
                conn.execute(
                    """
                    UPDATE chunks_lineage
                    SET status = 'ACTIVE'
                    WHERE tenant_id = ? AND canonical_url = ? AND document_hash = ?
                    """,
                    (tenant_id, canonical_url, document_hash),
                )
            else:
                conn.execute(
                    """
                    UPDATE documents
                    SET status = 'REVOKED', revoked_at = ?
                    WHERE tenant_id = ? AND canonical_url = ? AND document_hash = ?
                    """,
                    (now, tenant_id, canonical_url, document_hash),
                )
                conn.execute(
                    """
                    UPDATE chunks_lineage
                    SET status = 'REVOKED', revoked_at = ?
                    WHERE tenant_id = ? AND canonical_url = ? AND document_hash = ?
                    """,
                    (now, tenant_id, canonical_url, document_hash),
                )

            self._insert_telemetry_row(
                conn,
                trace_id=effective_trace,
                tenant_id=tenant_id,
                component="aegis-rag-ingest",
                stage="hitl_quarantine_decision",
                latency_ms=0.0,
                tokens_used=0,
                tokens_saved=0,
                status=target_q_status,
                metadata={
                    "quarantine_id": quarantine_id,
                    "reviewed_by": reviewed_by,
                    "note": note,
                    "document_hash": document_hash,
                },
                created_at=now,
            )

            updated = conn.execute(
                "SELECT * FROM quarantine_queue WHERE quarantine_id = ?",
                (quarantine_id,),
            ).fetchone()
            assert updated is not None

        return QuarantineItem(
            quarantine_id=str(updated["quarantine_id"]),
            trace_id=str(updated["trace_id"]),
            tenant_id=str(updated["tenant_id"]),
            canonical_url=str(updated["canonical_url"]),
            document_hash=str(updated["document_hash"]),
            risk_score=int(updated["risk_score"]),
            matched_rules=json.loads(str(updated["matched_rules_json"] or "[]")),
            excerpt=str(updated["excerpt"]),
            status=str(updated["status"]),
            reviewed_by=str(updated["reviewed_by"]) if updated["reviewed_by"] is not None else None,
            reviewed_at=str(updated["reviewed_at"]) if updated["reviewed_at"] is not None else None,
            created_at=str(updated["created_at"]),
        )

    def atomic_revoke_source(
        self,
        *,
        trace_id: str,
        tenant_id: str,
        canonical_url: str | None,
        document_hash: str | None,
        reason: str,
        purge_fn: Callable[[str, list[str]], int],
        manifest_id: str,
    ) -> tuple[list[str], list[str], int, str]:
        """Atomically tombstone documents/chunks as REVOKED, purge vectors, and log telemetry."""
        clauses = ["tenant_id = ?"]
        params: list[Any] = [tenant_id]
        if canonical_url:
            clauses.append("canonical_url = ?")
            params.append(canonical_url)
        if document_hash:
            clauses.append("document_hash = ?")
            params.append(document_hash)
        where_sql = " AND ".join(clauses)
        revoked_at = utc_now_iso()

        with self._lock, self._connect() as conn:
            doc_rows = conn.execute(
                f"SELECT document_hash FROM documents WHERE {where_sql}",
                params,
            ).fetchall()
            chunk_rows = conn.execute(
                f"SELECT chunk_id FROM chunks_lineage WHERE {where_sql} ORDER BY chunk_index ASC",
                params,
            ).fetchall()

            doc_hashes = sorted({str(r["document_hash"]) for r in doc_rows})
            chunk_ids = [str(r["chunk_id"]) for r in chunk_rows]

            conn.execute(
                f"UPDATE documents SET status = 'REVOKED', revoked_at = ? WHERE {where_sql}",
                [revoked_at, *params],
            )
            conn.execute(
                f"UPDATE chunks_lineage SET status = 'REVOKED', revoked_at = ? WHERE {where_sql}",
                [revoked_at, *params],
            )

            purged_count = int(purge_fn(tenant_id, chunk_ids))

            self._insert_telemetry_row(
                conn,
                trace_id=trace_id,
                tenant_id=tenant_id,
                component="aegis-rag-ingest",
                stage="kill_switch_revoke",
                latency_ms=0.0,
                tokens_used=0,
                tokens_saved=0,
                status="REVOKED",
                metadata={
                    "manifest_id": manifest_id,
                    "canonical_url": canonical_url,
                    "document_hash": document_hash,
                    "reason": reason,
                    "document_hashes_revoked": doc_hashes,
                    "chunk_ids_count": len(chunk_ids),
                    "purged_count": purged_count,
                },
                created_at=revoked_at,
            )

        return doc_hashes, chunk_ids, purged_count, revoked_at

    def record_telemetry_event(
        self,
        *,
        trace_id: str,
        tenant_id: str,
        component: str,
        stage: str,
        latency_ms: float,
        tokens_used: int,
        tokens_saved: int,
        status: str,
        metadata: dict[str, Any] | None = None,
    ) -> int:
        """Append one Control-Plane compatible row to `telemetry_events`."""
        now = utc_now_iso()
        with self._lock, self._connect() as conn:
            return self._insert_telemetry_row(
                conn,
                trace_id=trace_id,
                tenant_id=tenant_id,
                component=component,
                stage=stage,
                latency_ms=latency_ms,
                tokens_used=tokens_used,
                tokens_saved=tokens_saved,
                status=status,
                metadata=metadata or {},
                created_at=now,
            )

    @staticmethod
    def _insert_telemetry_row(
        conn: sqlite3.Connection,
        *,
        trace_id: str,
        tenant_id: str,
        component: str,
        stage: str,
        latency_ms: float,
        tokens_used: int,
        tokens_saved: int,
        status: str,
        metadata: dict[str, Any],
        created_at: str,
    ) -> int:
        cur = conn.execute(
            """
            INSERT INTO telemetry_events (
                trace_id, tenant_id, component, stage, latency_ms,
                tokens_used, tokens_saved, status, metadata_json, created_at
            ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
            """,
            (
                trace_id,
                tenant_id,
                component,
                stage,
                round(float(latency_ms), 3),
                int(tokens_used),
                int(tokens_saved),
                status,
                json.dumps(metadata, sort_keys=True),
                created_at,
            ),
        )
        return int(cur.lastrowid or 0)

    def get_audit_receipt(self, trace_id: str) -> AuditReceipt | None:
        """Build complete auditable lineage & telemetry receipt for a `trace_id`."""
        with self._lock, self._connect() as conn:
            t_rows = conn.execute(
                "SELECT * FROM telemetry_events WHERE trace_id = ? ORDER BY event_id ASC",
                (trace_id,),
            ).fetchall()
            q_rows = conn.execute(
                "SELECT * FROM quarantine_queue WHERE trace_id = ? ORDER BY created_at ASC",
                (trace_id,),
            ).fetchall()

            if not t_rows and not q_rows:
                return None

            doc_keys: set[tuple[str, str]] = set()
            telemetry: list[TelemetryEventRecord] = []
            for r in t_rows:
                meta = json.loads(str(r["metadata_json"] or "{}"))
                telemetry.append(
                    TelemetryEventRecord(
                        event_id=int(r["event_id"]),
                        trace_id=str(r["trace_id"]),
                        tenant_id=str(r["tenant_id"]),
                        component=str(r["component"]),
                        stage=str(r["stage"]),
                        latency_ms=float(r["latency_ms"]),
                        tokens_used=int(r["tokens_used"]),
                        tokens_saved=int(r["tokens_saved"]),
                        status=str(r["status"]),
                        metadata=meta,
                        created_at=str(r["created_at"]),
                    )
                )
                dh = meta.get("document_hash")
                if isinstance(dh, str) and dh:
                    doc_keys.add((str(r["tenant_id"]), dh))
                for d_item in meta.get("document_hashes_revoked") or []:
                    if isinstance(d_item, str) and d_item:
                        doc_keys.add((str(r["tenant_id"]), d_item))

            for qr in q_rows:
                doc_keys.add((str(qr["tenant_id"]), str(qr["document_hash"])))

            documents: list[dict[str, Any]] = []
            chunks: list[dict[str, Any]] = []
            for t_id, d_hash in sorted(doc_keys):
                for dr in conn.execute(
                    "SELECT * FROM documents WHERE tenant_id = ? AND document_hash = ?",
                    (t_id, d_hash),
                ).fetchall():
                    documents.append(dict(dr))
                for cr in conn.execute(
                    "SELECT * FROM chunks_lineage WHERE tenant_id = ? AND document_hash = ? ORDER BY chunk_index ASC",
                    (t_id, d_hash),
                ).fetchall():
                    chunks.append(dict(cr))

            quarantine_items = [
                {
                    "quarantine_id": str(qr["quarantine_id"]),
                    "trace_id": str(qr["trace_id"]),
                    "tenant_id": str(qr["tenant_id"]),
                    "canonical_url": str(qr["canonical_url"]),
                    "document_hash": str(qr["document_hash"]),
                    "risk_score": int(qr["risk_score"]),
                    "matched_rules": json.loads(str(qr["matched_rules_json"] or "[]")),
                    "excerpt": str(qr["excerpt"]),
                    "status": str(qr["status"]),
                    "reviewed_by": qr["reviewed_by"],
                    "reviewed_at": qr["reviewed_at"],
                    "created_at": str(qr["created_at"]),
                }
                for qr in q_rows
            ]

        return AuditReceipt(
            trace_id=trace_id,
            telemetry_events=telemetry,
            documents=documents,
            chunks=chunks,
            quarantine_items=quarantine_items,
        )

    def get_health_counts(self) -> dict[str, Any]:
        """Return WAL status and document/quarantine status counts."""
        counts = {"ACTIVE": 0, "QUARANTINED": 0, "REVOKED": 0, "BLOCKED_SSRF": 0}
        with self._lock, self._connect() as conn:
            mode = str(conn.execute("PRAGMA journal_mode;").fetchone()[0]).lower()
            for r in conn.execute(
                "SELECT status, COUNT(*) AS cnt FROM documents GROUP BY status"
            ).fetchall():
                counts[str(r["status"])] = int(r["cnt"])
            pending_q = int(
                conn.execute(
                    "SELECT COUNT(*) FROM quarantine_queue WHERE status = 'PENDING'"
                ).fetchone()[0]
            )
            chunks_active = int(
                conn.execute(
                    "SELECT COUNT(*) FROM chunks_lineage WHERE status = 'ACTIVE'"
                ).fetchone()[0]
            )
        return {
            "journal_mode": mode,
            "documents": counts,
            "pending_quarantine": pending_q,
            "active_chunks": chunks_active,
        }
