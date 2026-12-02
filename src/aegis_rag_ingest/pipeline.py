"""5-gate Zero-Trust Web-to-RAG orchestrator connecting guard, sanitizer, taint, lineage & kill-switch."""

from __future__ import annotations

import hashlib
import os
import time
import uuid

import httpx

from aegis_rag_ingest.chunker import chunk_markdown, compute_document_hash
from aegis_rag_ingest.lineage_store import LineageStore, utc_now_iso
from aegis_rag_ingest.models import (
    IngestResponse,
    QuarantineItem,
    RevocationManifest,
    TaintScanResult,
    TaintedChunkEnvelope,
)
from aegis_rag_ingest.network_guard import (
    DnsResolver,
    NetworkGuard,
    NetworkGuardError,
    canonicalize_url,
)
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
from aegis_rag_ingest.taint_scanner import scan_document_and_chunks, seal_biba_envelope
from aegis_rag_ingest.vault_notifier import VaultBibaNotifier, VaultTaintNotificationError


class IngestPipeline:
    """5-gate orchestration pipeline enforcing SSRF blocking, decontamination, Biba sealing & lineage."""

    def __init__(
        self,
        *,
        policy: IngestPolicy | None = None,
        store: LineageStore | None = None,
        vector_purge: VectorPurgePort | None = None,
        dns_resolver: DnsResolver | None = None,
        transport: httpx.BaseTransport | None = None,
        signing_secret: str | None = None,
        vault_notifier: VaultBibaNotifier | None = None,
        s2s_signing_secret: str | None = None,
        vault_transport: httpx.BaseTransport | None = None,
        semantic_verifier: SemanticVerifier | None = None,
    ) -> None:
        self.policy = policy or load_ingest_policy()
        self.store = store or LineageStore()
        self.semantic_verifier: SemanticVerifier | None = semantic_verifier
        self.vector_purge: VectorPurgePort = vector_purge or InMemoryVectorPurgeAdapter()
        self.network_guard = NetworkGuard(
            self.policy,
            dns_resolver=dns_resolver,
            transport=transport,
        )
        self.revocation_service = RevocationService(
            self.store,
            self.vector_purge,
            signing_secret=signing_secret,
        )
        if vault_notifier is not None:
            self.vault_notifier: VaultBibaNotifier | None = vault_notifier
        elif self.policy.vault_taint_url and s2s_signing_secret:
            self.vault_notifier = VaultBibaNotifier(
                vault_base_url=self.policy.vault_taint_url,
                s2s_signing_secret=s2s_signing_secret,
                node_id=self.policy.vault_node_id,
                transport=vault_transport,
            )
        else:
            self.vault_notifier = None

    def _notify_vault_taint(self, *, trace_id: str, tenant_id: str, reason: str) -> None:
        if self.vault_notifier is None:
            return
        t0 = time.perf_counter()
        try:
            self.vault_notifier.notify_taint(
                trace_id=trace_id,
                tenant_id=tenant_id,
                trust_level="UNTRUSTED_WEB",
                reason=reason,
            )
            self.store.record_telemetry_event(
                trace_id=trace_id,
                tenant_id=tenant_id,
                component="aegis-rag-ingest",
                stage="vault_taint_webhook",
                latency_ms=(time.perf_counter() - t0) * 1000.0,
                tokens_used=0,
                tokens_saved=0,
                status="TAINT_NOTIFIED",
                metadata={"reason": reason},
            )
        except VaultTaintNotificationError as exc:
            self.store.record_telemetry_event(
                trace_id=trace_id,
                tenant_id=tenant_id,
                component="aegis-rag-ingest",
                stage="vault_taint_webhook",
                latency_ms=(time.perf_counter() - t0) * 1000.0,
                tokens_used=0,
                tokens_saved=0,
                status="TAINT_NOTIFY_FAILED",
                metadata={"reason": reason, "error": str(exc)[:200]},
            )
            if self.policy.fail_closed_on_taint_error:
                raise

    def _run_semantic_gate(
        self,
        *,
        text: str,
        already_quarantined: bool,
        trace_id: str,
        tenant_id: str,
    ) -> SemanticVerdict:
        if already_quarantined:
            verdict = SemanticVerdict(
                flagged=False,
                score=None,
                provider="gate3_deterministic",
                status="skipped",
                reason="already_quarantined",
            )
            if self.policy.semantic_gate_enabled:
                self.store.record_telemetry_event(
                    trace_id=trace_id,
                    tenant_id=tenant_id,
                    component="aegis-rag-ingest",
                    stage="semantic_gate",
                    latency_ms=0.0,
                    tokens_used=0,
                    tokens_saved=0,
                    status="SKIPPED",
                    metadata={"reason": "already_quarantined"},
                )
            return verdict

        if not self.policy.semantic_gate_enabled:
            return SemanticVerdict(
                flagged=False,
                score=None,
                provider="disabled",
                status="skipped",
                reason="disabled",
            )

        t0 = time.perf_counter()
        verifier = self.semantic_verifier
        if verifier is None:
            if not (os.getenv("INOLA_API_KEY") or "").strip():
                verdict = SemanticVerdict(
                    flagged=False,
                    score=None,
                    provider="inola:cordon-mini",
                    status="fail_closed",
                    reason="missing_api_key",
                    audit_code="GATE4_FAIL_CLOSED_MISSING_API_KEY",
                )
            else:
                verifier = InolaCordonVerifier(
                    timeout_seconds=self.policy.semantic_gate_timeout_seconds,
                )
        if verifier is not None:
            try:
                raw_verdict = verifier.verify(
                    text,
                    timeout_seconds=self.policy.semantic_gate_timeout_seconds,
                )
                verdict = apply_semantic_threshold(
                    raw_verdict,
                    self.policy.semantic_gate_score_threshold,
                )
            except Exception:
                verdict = SemanticVerdict(
                    flagged=False,
                    score=None,
                    provider=getattr(verifier, "provider_name", "custom"),
                    status="fail_closed",
                    reason="verifier_exception",
                    audit_code="GATE4_FAIL_CLOSED_ERROR",
                )

        latency_ms = (time.perf_counter() - t0) * 1000.0
        tel_status = (
            "QUARANTINED"
            if verdict.flagged
            else "PASS"
            if verdict.status == "clean"
            else (verdict.audit_code or "GATE4_FAIL_CLOSED_ERROR")
        )
        self.store.record_telemetry_event(
            trace_id=trace_id,
            tenant_id=tenant_id,
            component="aegis-rag-ingest",
            stage="semantic_gate",
            latency_ms=latency_ms,
            tokens_used=0,
            tokens_saved=0,
            status=tel_status,
            metadata={
                "provider": verdict.provider,
                "gate_status": verdict.status,
                "score": verdict.score,
                "reason": verdict.reason,
            },
        )
        return verdict

    def ingest_url(
        self,
        *,
        tenant_id: str,
        url: str,
        trace_id: str | None = None,
    ) -> IngestResponse:
        """Execute all 5 Zero-Trust ingestion gates and return Biba-sealed chunks or block status."""
        resolved_trace = (trace_id or "").strip() or f"trc-{uuid.uuid4().hex[:16]}"
        overall_start = time.perf_counter()

        # Gate 1: Anti-SSRF network fetch
        t_net0 = time.perf_counter()
        try:
            fetched = self.network_guard.fetch(url)
            net_ms = (time.perf_counter() - t_net0) * 1000.0
            self.store.record_telemetry_event(
                trace_id=resolved_trace,
                tenant_id=tenant_id,
                component="aegis-rag-ingest",
                stage="network_guard",
                latency_ms=net_ms,
                tokens_used=0,
                tokens_saved=0,
                status="OK",
                metadata={
                    "canonical_url": fetched.canonical_url,
                    "final_url": fetched.final_url,
                    "redirects_followed": fetched.redirects_followed,
                    "resolved_ips": fetched.resolved_ips,
                    "byte_length": fetched.byte_length,
                },
            )
        except NetworkGuardError as exc:
            net_ms = (time.perf_counter() - t_net0) * 1000.0
            try:
                norm_url, _ = canonicalize_url(url)
            except NetworkGuardError:
                norm_url = url.strip()
            block_hash = hashlib.sha256(f"BLOCKED_SSRF:{norm_url}".encode("utf-8")).hexdigest()
            self.store.persist_blocked_ssrf(
                trace_id=resolved_trace,
                tenant_id=tenant_id,
                source_url=url,
                canonical_url=norm_url,
                block_hash=block_hash,
                reason=str(exc),
                latency_ms=net_ms,
            )
            return IngestResponse(
                ok=False,
                trace_id=resolved_trace,
                tenant_id=tenant_id,
                source_url=url,
                canonical_url=norm_url,
                status="BLOCKED_SSRF",
                blocked_reason=str(exc),
            )

        # Gate 2: Deterministic DOM + CSS stealth + Unicode smuggling decontamination
        t_san0 = time.perf_counter()
        report = sanitize_html(fetched.body_text, content_type=fetched.content_type)
        san_ms = (time.perf_counter() - t_san0) * 1000.0
        self.store.record_telemetry_event(
            trace_id=resolved_trace,
            tenant_id=tenant_id,
            component="aegis-rag-ingest",
            stage="sanitizer",
            latency_ms=san_ms,
            tokens_used=report.sanitized_tokens_est,
            tokens_saved=report.tokens_saved,
            status="OK",
            metadata={
                "canonical_url": fetched.canonical_url,
                "stripped_executable_tags": report.stripped_executable_tags,
                "stripped_comments": report.stripped_comments,
                "hidden_nodes_stripped": report.hidden_nodes_stripped,
                "unicode_smuggling_stripped": report.unicode_smuggling_stripped,
                "reduction_pct": report.reduction_pct,
            },
        )

        # Gate 3: Content SHA-256 + idempotency check
        doc_hash = compute_document_hash(report.sanitized_markdown)
        existing_active = self.store.get_active_document(
            tenant_id, fetched.canonical_url, doc_hash
        )
        if existing_active is not None:
            total_ms = (time.perf_counter() - overall_start) * 1000.0
            self.store.record_telemetry_event(
                trace_id=resolved_trace,
                tenant_id=tenant_id,
                component="aegis-rag-ingest",
                stage="deduplication",
                latency_ms=total_ms,
                tokens_used=0,
                tokens_saved=report.tokens_saved,
                status="DEDUPLICATED",
                metadata={
                    "canonical_url": fetched.canonical_url,
                    "document_hash": doc_hash,
                },
            )
            return IngestResponse(
                ok=True,
                trace_id=resolved_trace,
                tenant_id=tenant_id,
                source_url=url,
                canonical_url=fetched.canonical_url,
                status="ACTIVE",
                deduplicated=True,
                document_hash=doc_hash,
                risk_score=int(existing_active["risk_score"]),
                raw_tokens_est=report.raw_tokens_est,
                sanitized_tokens_est=report.sanitized_tokens_est,
                tokens_saved=report.tokens_saved,
                reduction_pct=report.reduction_pct,
                hidden_nodes_stripped=report.hidden_nodes_stripped,
                unicode_smuggling_stripped=report.unicode_smuggling_stripped,
                chunks=[],
            )

        # Deterministic chunking & Gate 4: Indirect injection risk scoring
        t_scan0 = time.perf_counter()
        chunks = chunk_markdown(
            report.sanitized_markdown,
            tenant_id=tenant_id,
            canonical_url=fetched.canonical_url,
            document_hash=doc_hash,
            chunk_size_chars=self.policy.chunk_size_chars,
            chunk_overlap_chars=self.policy.chunk_overlap_chars,
        )
        scan, chunk_scores = scan_document_and_chunks(
            report,
            chunks,
            quarantine_threshold=self.policy.quarantine_risk_threshold,
        )
        scan_ms = (time.perf_counter() - t_scan0) * 1000.0
        self.store.record_telemetry_event(
            trace_id=resolved_trace,
            tenant_id=tenant_id,
            component="aegis-rag-ingest",
            stage="taint_scanner",
            latency_ms=scan_ms,
            tokens_used=report.sanitized_tokens_est,
            tokens_saved=0,
            status="QUARANTINED" if scan.quarantined else "PASS",
            metadata={
                "canonical_url": fetched.canonical_url,
                "document_hash": doc_hash,
                "risk_score": scan.risk_score,
                "matched_rules": scan.matched_rules,
            },
        )

        semantic_verdict = self._run_semantic_gate(
            text=report.sanitized_markdown,
            already_quarantined=scan.quarantined,
            trace_id=resolved_trace,
            tenant_id=tenant_id,
        )
        if semantic_verdict.flagged and not scan.quarantined:
            rule_tag = f"GATE4_SEMANTIC_FLAGGED:{semantic_verdict.provider}"
            updated_rules = list(scan.matched_rules)
            if rule_tag not in updated_rules:
                updated_rules.append(rule_tag)
            scan = TaintScanResult(
                risk_score=max(scan.risk_score, self.policy.quarantine_risk_threshold),
                matched_rules=updated_rules,
                quarantined=True,
                excerpt=scan.excerpt or report.sanitized_markdown[:280],
            )

        ingested_at = utc_now_iso()
        total_ms = (time.perf_counter() - overall_start) * 1000.0

        if scan.quarantined:
            quarantine_id = self.store.persist_quarantined_document(
                trace_id=resolved_trace,
                tenant_id=tenant_id,
                source_url=url,
                canonical_url=fetched.canonical_url,
                document_hash=doc_hash,
                report=report,
                scan=scan,
                chunks=chunks,
                chunk_scores=chunk_scores,
                ingested_at=ingested_at,
                total_latency_ms=total_ms,
            )
            self._notify_vault_taint(
                trace_id=resolved_trace,
                tenant_id=tenant_id,
                reason=(
                    "rag_semantic_quarantined_injection"
                    if semantic_verdict.flagged
                    else "rag_quarantined_prompt_injection"
                ),
            )
            gate4_provider = (
                None
                if semantic_verdict.status == "skipped" and semantic_verdict.reason == "disabled"
                else semantic_verdict.provider
            )
            return IngestResponse(
                ok=False,
                trace_id=resolved_trace,
                tenant_id=tenant_id,
                source_url=url,
                canonical_url=fetched.canonical_url,
                status="QUARANTINED",
                deduplicated=False,
                trust_classification="UNTRUSTED_QUARANTINED",
                biba_integrity="LOW",
                can_authorize_mutation=False,
                semantic_verified_clean=False,
                semantic_gate_status=semantic_verdict.status,
                semantic_gate_provider=gate4_provider,
                semantic_gate_score=semantic_verdict.score,
                semantic_gate_reason=semantic_verdict.reason,
                document_hash=doc_hash,
                risk_score=scan.risk_score,
                matched_rules=scan.matched_rules,
                quarantine_id=quarantine_id,
                raw_tokens_est=report.raw_tokens_est,
                sanitized_tokens_est=report.sanitized_tokens_est,
                tokens_saved=report.tokens_saved,
                reduction_pct=report.reduction_pct,
                hidden_nodes_stripped=report.hidden_nodes_stripped,
                unicode_smuggling_stripped=report.unicode_smuggling_stripped,
                chunks=[],
            )

        # Gate 5: Seal Biba LOW / UNTRUSTED_WEB envelopes & commit WAL lineage
        envelopes: list[TaintedChunkEnvelope] = [
            seal_biba_envelope(
                ch,
                document_hash=doc_hash,
                tenant_id=tenant_id,
                source_url=url,
                canonical_url=fetched.canonical_url,
                ingested_at=ingested_at,
                risk_score=chunk_scores.get(ch.chunk_id, scan.risk_score),
                semantic_verdict=semantic_verdict,
            )
            for ch in chunks
        ]

        self.store.persist_active_ingestion(
            trace_id=resolved_trace,
            tenant_id=tenant_id,
            source_url=url,
            canonical_url=fetched.canonical_url,
            document_hash=doc_hash,
            report=report,
            scan=scan,
            chunks=chunks,
            chunk_scores=chunk_scores,
            ingested_at=ingested_at,
            total_latency_ms=total_ms,
        )

        self._notify_vault_taint(
            trace_id=resolved_trace,
            tenant_id=tenant_id,
            reason="rag_untrusted_web_ingest",
        )

        upsert_hook = getattr(self.vector_purge, "upsert_chunks", None)
        if callable(upsert_hook):
            upsert_hook(tenant_id, envelopes)

        verified_clean = bool(semantic_verdict.status == "clean" and not semantic_verdict.flagged)
        gate4_provider = None if semantic_verdict.status == "skipped" else semantic_verdict.provider
        return IngestResponse(
            ok=True,
            trace_id=resolved_trace,
            tenant_id=tenant_id,
            source_url=url,
            canonical_url=fetched.canonical_url,
            status="ACTIVE",
            deduplicated=False,
            trust_classification="EXTERNAL_VERIFIED_CLEAN" if verified_clean else "UNTRUSTED_WEB",
            biba_integrity="LOW",
            can_authorize_mutation=False,
            semantic_verified_clean=verified_clean,
            semantic_gate_status=semantic_verdict.status,
            semantic_gate_provider=gate4_provider,
            semantic_gate_score=semantic_verdict.score,
            semantic_gate_reason=semantic_verdict.reason,
            document_hash=doc_hash,
            risk_score=scan.risk_score,
            matched_rules=scan.matched_rules,
            raw_tokens_est=report.raw_tokens_est,
            sanitized_tokens_est=report.sanitized_tokens_est,
            tokens_saved=report.tokens_saved,
            reduction_pct=report.reduction_pct,
            hidden_nodes_stripped=report.hidden_nodes_stripped,
            unicode_smuggling_stripped=report.unicode_smuggling_stripped,
            chunks=envelopes,
        )

    def revoke_source(
        self,
        *,
        tenant_id: str,
        canonical_url: str | None = None,
        document_hash: str | None = None,
        reason: str = "compromised_source",
        trace_id: str | None = None,
    ) -> RevocationManifest:
        """Invoke atomic WAL + VectorPurgePort kill-switch and return signed manifest."""
        return self.revocation_service.revoke_source(
            tenant_id=tenant_id,
            canonical_url=canonical_url,
            document_hash=document_hash,
            reason=reason,
            trace_id=trace_id,
        )

    def decide_quarantine(
        self,
        quarantine_id: str,
        *,
        decision: str,
        reviewed_by: str,
        note: str = "",
        trace_id: str | None = None,
    ) -> QuarantineItem:
        """Apply human HITL quarantine decision atomically."""
        return self.store.decide_quarantine(
            quarantine_id,
            decision=decision,
            reviewed_by=reviewed_by,
            note=note,
            trace_id=trace_id,
        )
