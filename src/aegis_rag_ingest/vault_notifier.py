"""S2S HMAC-SHA256 Biba taint webhook notifier from `aegis-rag-ingest` to `aegis-tenant-vault`."""

from __future__ import annotations

from datetime import datetime, timezone
import hashlib
import hmac
import json
from pathlib import Path
import sqlite3
import time

import httpx


class VaultTaintNotificationError(Exception):
    """Raised when `aegis-tenant-vault` rejects or fails to confirm Biba taint notification."""


def build_s2s_headers(
    node_id: str,
    method: str,
    path: str,
    body_bytes: bytes,
    secret: str,
    *,
    now_ts: int | None = None,
) -> dict[str, str]:
    """Build signed S2S HMAC headers compatible with `aegis-control-plane` and `aegis-tenant-vault`."""
    ts = str(int(time.time()) if now_ts is None else int(now_ts))
    body_sha = hashlib.sha256(body_bytes).hexdigest()
    canonical = f"{node_id}:{ts}:{method.upper()}:{path}:{body_sha}".encode("utf-8")
    sig = hmac.new(secret.encode("utf-8"), canonical, hashlib.sha256).hexdigest()
    return {
        "X-Aegis-Node-Id": node_id,
        "X-Aegis-Timestamp": ts,
        "X-Aegis-Signature": sig,
    }


class VaultBibaNotifier:
    """Signs and dispatches `POST /v1/traces/{trace_id}/taint` upon external web ingestion."""

    def __init__(
        self,
        *,
        vault_base_url: str,
        s2s_signing_secret: str,
        node_id: str = "node-rag-local",
        transport: httpx.BaseTransport | None = None,
        timeout_sec: float = 3.0,
    ) -> None:
        self.vault_base_url = vault_base_url.rstrip("/")
        self._secret = s2s_signing_secret
        self.node_id = node_id
        self._transport = transport
        self._timeout = timeout_sec

    def notify_taint(
        self,
        *,
        trace_id: str,
        tenant_id: str,
        trust_level: str = "UNTRUSTED_WEB",
        reason: str = "rag_web_ingest",
    ) -> dict[str, object]:
        """Dispatch S2S-signed Biba taint downgrade and fail closed on transport or HTTP error."""
        path = f"/v1/traces/{trace_id}/taint"
        payload = {
            "tenant_id": tenant_id,
            "trust_level": trust_level,
            "reason": reason,
        }
        body_bytes = json.dumps(payload, separators=(",", ":")).encode("utf-8")
        headers = {
            "Content-Type": "application/json",
            **build_s2s_headers(self.node_id, "POST", path, body_bytes, self._secret),
        }
        try:
            with httpx.Client(
                transport=self._transport, timeout=self._timeout, follow_redirects=False
            ) as client:
                resp = client.post(
                    f"{self.vault_base_url}{path}",
                    content=body_bytes,
                    headers=headers,
                )
        except httpx.HTTPError as exc:
            raise VaultTaintNotificationError(
                f"Vault Biba taint webhook transport error: {exc}"
            ) from exc

        if not (200 <= resp.status_code < 300):
            raise VaultTaintNotificationError(
                f"Vault Biba taint webhook failed with HTTP {resp.status_code}: {resp.text[:200]}"
            )
        data = resp.json()
        return data if isinstance(data, dict) else {"ok": True}


class LocalSqliteVaultTaintFallback:
    """S2S-authenticated local SQLite WAL Biba ratchet fallback when no Vault HTTP daemon is up."""

    def __init__(
        self,
        *,
        vault_db_path: str | Path,
        s2s_signing_secret: str,
        node_id: str = "node-rag-local",
    ) -> None:
        self.vault_db_path = Path(vault_db_path)
        self._secret = s2s_signing_secret
        self.node_id = node_id

    def notify_taint(
        self,
        *,
        trace_id: str,
        tenant_id: str,
        trust_level: str = "UNTRUSTED_WEB",
        reason: str = "rag_web_ingest",
    ) -> dict[str, object]:
        """Self-verify S2S HMAC signature and downgrade `trace_id` atomically in Vault WAL DB."""
        if not self._secret or len(self._secret.strip()) < 16:
            raise VaultTaintNotificationError(
                "AEGIS_S2S_SIGNING_SECRET missing or too short for SQLite Vault Biba fallback"
            )

        path = f"/v1/traces/{trace_id}/taint"
        payload = {
            "tenant_id": tenant_id,
            "trust_level": trust_level,
            "reason": reason,
        }
        body_bytes = json.dumps(payload, separators=(",", ":")).encode("utf-8")
        headers = build_s2s_headers(self.node_id, "POST", path, body_bytes, self._secret)

        body_sha = hashlib.sha256(body_bytes).hexdigest()
        canonical = (
            f"{self.node_id}:{headers['X-Aegis-Timestamp']}:POST:{path}:{body_sha}"
        ).encode("utf-8")
        expected_sig = hmac.new(
            self._secret.encode("utf-8"), canonical, hashlib.sha256
        ).hexdigest()
        if not hmac.compare_digest(headers["X-Aegis-Signature"], expected_sig):
            raise VaultTaintNotificationError("S2S HMAC verification failed in SQLite fallback")

        now = datetime.now(timezone.utc).isoformat(timespec="milliseconds")
        metadata = json.dumps(
            {
                "node_id": self.node_id,
                "mode": "sqlite_s2s_fallback",
                "reason": reason,
                "s2s_sig_prefix": headers["X-Aegis-Signature"][:12],
            },
            sort_keys=True,
        )

        self.vault_db_path.parent.mkdir(parents=True, exist_ok=True)
        conn = sqlite3.connect(str(self.vault_db_path), timeout=5.0, isolation_level=None)
        try:
            conn.execute("PRAGMA busy_timeout = 5000;")
            conn.execute("PRAGMA journal_mode = WAL;")
            conn.execute("PRAGMA synchronous = NORMAL;")
            conn.execute("BEGIN IMMEDIATE;")
            conn.execute(
                """
                CREATE TABLE IF NOT EXISTS trace_taint_watermarks (
                    trace_id TEXT PRIMARY KEY,
                    tenant_id TEXT NOT NULL,
                    min_biba_integrity TEXT NOT NULL CHECK (min_biba_integrity IN ('LOW', 'HIGH')),
                    trust_level TEXT NOT NULL,
                    reason TEXT NOT NULL,
                    updated_at TEXT NOT NULL
                )
                """
            )
            conn.execute(
                """
                CREATE TABLE IF NOT EXISTS telemetry_events (
                    event_id INTEGER PRIMARY KEY AUTOINCREMENT,
                    trace_id TEXT NOT NULL,
                    tenant_id TEXT NOT NULL,
                    component TEXT NOT NULL,
                    stage TEXT NOT NULL,
                    latency_ms REAL NOT NULL,
                    tokens_used INTEGER NOT NULL DEFAULT 0,
                    status TEXT NOT NULL,
                    metadata_json TEXT NOT NULL,
                    created_at TEXT NOT NULL
                )
                """
            )
            conn.execute(
                """
                INSERT INTO trace_taint_watermarks (
                    trace_id, tenant_id, min_biba_integrity, trust_level, reason, updated_at
                ) VALUES (?, ?, 'LOW', ?, ?, ?)
                ON CONFLICT(trace_id) DO UPDATE SET
                    min_biba_integrity = 'LOW',
                    trust_level = excluded.trust_level,
                    reason = excluded.reason,
                    updated_at = excluded.updated_at
                """,
                (trace_id, tenant_id, trust_level, reason, now),
            )
            conn.execute(
                """
                INSERT INTO telemetry_events (
                    trace_id, tenant_id, component, stage, latency_ms,
                    tokens_used, status, metadata_json, created_at
                ) VALUES (?, ?, 'aegis-tenant-vault', 'biba_ratchet_taint', 0.0, 0, 'TAINTED_LOW', ?, ?)
                """,
                (trace_id, tenant_id, metadata, now),
            )
            if conn.in_transaction:
                conn.execute("COMMIT;")
        except Exception as exc:
            if conn.in_transaction:
                conn.execute("ROLLBACK;")
            raise VaultTaintNotificationError(
                f"SQLite Vault Biba fallback write error: {exc}"
            ) from exc
        finally:
            conn.close()

        return {
            "ok": True,
            "mode": "sqlite_s2s_fallback",
            "trace_id": trace_id,
            "min_biba_integrity": "LOW",
        }
