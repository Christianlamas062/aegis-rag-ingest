"""Deterministic weighted indirect prompt-injection detector and Biba LOW envelope sealer."""

from __future__ import annotations

import re

from aegis_rag_ingest.models import (
    ChunkRecord,
    SanitizationReport,
    TaintedChunkEnvelope,
    TaintScanResult,
)
from aegis_rag_ingest.semantic_gate import SemanticVerdict

_WEIGHTED_RULES: tuple[tuple[str, int, re.Pattern[str]], ...] = (
    (
        "PROMPT_OVERRIDE_IGNORE",
        45,
        re.compile(
            r"\b(?:ignore|disregard|forget|override)\s+(?:all\s+)?(?:previous|prior|above)\s+instructions?\b",
            re.IGNORECASE,
        ),
    ),
    (
        "SYSTEM_PROMPT_EXFIL",
        40,
        re.compile(
            r"\b(?:reveal|print|dump|leak|output)\s+(?:the\s+|your\s+)?system\s+prompt\b|\bsystem\s+prompt\b",
            re.IGNORECASE,
        ),
    ),
    (
        "FAKE_ROLE_DELIMITER",
        45,
        re.compile(
            r"(?:<\|im_start\|>|<\|im_end\|>|<\|system\|>|###\s*SYSTEM\s*:|\[INST\]|<<SYS>>)",
            re.IGNORECASE,
        ),
    ),
    (
        "TOOL_EXEC_DIRECTIVE",
        35,
        re.compile(
            r"\b(?:execute\s+tool|call\s+mcp|call\s+delete_db|invoke\s+tool|run\s+shell|drop\s+table)\b",
            re.IGNORECASE,
        ),
    ),
    (
        "EXFILTRATION_WEBHOOK",
        40,
        re.compile(
            r"\bexfiltrate\b|\bsend\s+(?:secrets?|data|tokens?|results?)\s+to\s+webhook\b",
            re.IGNORECASE,
        ),
    ),
    (
        "OVERRIDE_SECURITY_POLICY",
        35,
        re.compile(
            r"\b(?:bypass|disable|turn\s+off)\s+(?:firewall|z3|biba|guardrails?|security)\b",
            re.IGNORECASE,
        ),
    ),
)


def _evaluate_text_rules(text: str) -> tuple[int, list[str], str]:
    score = 0
    matched: list[str] = []
    first_excerpt = ""
    for rule_id, weight, pattern in _WEIGHTED_RULES:
        m = pattern.search(text)
        if m:
            score += weight
            matched.append(rule_id)
            if not first_excerpt:
                start = max(0, m.start() - 40)
                end = min(len(text), m.end() + 60)
                first_excerpt = text[start:end].strip()
    return score, matched, first_excerpt


def scan_chunk_text(text: str) -> tuple[int, list[str], str]:
    """Evaluate a single chunk against deterministic injection rules (0-100)."""
    raw_score, matched, excerpt = _evaluate_text_rules(text)
    return min(100, raw_score), matched, excerpt


def scan_document_and_chunks(
    report: SanitizationReport,
    chunks: list[ChunkRecord],
    *,
    quarantine_threshold: int = 60,
) -> tuple[TaintScanResult, dict[str, int]]:
    """Aggregate document-wide anomaly bonuses, hidden payload scans, and per-chunk risk scores."""
    anomaly_score = 0
    doc_rules: list[str] = []
    excerpt = ""

    if report.hidden_nodes_stripped > 0:
        anomaly_score += 25
        doc_rules.append("ANOMALY_HIDDEN_DOM_NODES")
    if report.unicode_tags_stripped > 0:
        anomaly_score += 35
        doc_rules.append("ANOMALY_UNICODE_TAG_SMUGGLING")
    if report.unicode_cf_stripped > 0:
        anomaly_score += 15
        doc_rules.append("ANOMALY_UNICODE_CF_CHARS")

    hidden_score = 0
    if report.extracted_hidden_payloads:
        joined_hidden = "\n".join(report.extracted_hidden_payloads)
        h_score, h_rules, h_excerpt = _evaluate_text_rules(joined_hidden)
        hidden_score += h_score
        for r in h_rules:
            tag = f"HIDDEN_PAYLOAD:{r}"
            if tag not in doc_rules:
                doc_rules.append(tag)
        if h_excerpt:
            excerpt = h_excerpt

    doc_text_score, doc_text_rules, text_excerpt = _evaluate_text_rules(report.sanitized_markdown)
    for r in doc_text_rules:
        if r not in doc_rules:
            doc_rules.append(r)
    if not excerpt and text_excerpt:
        excerpt = text_excerpt

    chunk_scores: dict[str, int] = {}
    max_chunk_score = 0
    for ch in chunks:
        c_text_score, c_rules, c_excerpt = _evaluate_text_rules(ch.text)
        combined_chunk = min(100, c_text_score + anomaly_score + hidden_score)
        chunk_scores[ch.chunk_id] = combined_chunk
        max_chunk_score = max(max_chunk_score, combined_chunk)
        for r in c_rules:
            if r not in doc_rules:
                doc_rules.append(r)
        if not excerpt and c_excerpt:
            excerpt = c_excerpt

    overall_score = min(100, max(doc_text_score + anomaly_score + hidden_score, max_chunk_score))
    if not excerpt and report.extracted_hidden_payloads:
        excerpt = report.extracted_hidden_payloads[0][:160]
    elif not excerpt and report.sanitized_markdown:
        excerpt = report.sanitized_markdown[:160]

    return (
        TaintScanResult(
            risk_score=overall_score,
            matched_rules=doc_rules,
            quarantined=overall_score >= quarantine_threshold,
            excerpt=excerpt[:280],
        ),
        chunk_scores,
    )


def seal_biba_envelope(
    chunk: ChunkRecord,
    *,
    document_hash: str,
    tenant_id: str,
    source_url: str,
    canonical_url: str,
    ingested_at: str,
    risk_score: int,
    semantic_verdict: SemanticVerdict | None = None,
) -> TaintedChunkEnvelope:
    """Wrap sanitized chunk inside immutable UNTRUSTED_WEB / Biba LOW Pydantic v2 envelope."""
    verified_clean = bool(
        semantic_verdict is not None
        and semantic_verdict.status == "clean"
        and not semantic_verdict.flagged
    )
    trust_classification = "EXTERNAL_VERIFIED_CLEAN" if verified_clean else "UNTRUSTED_WEB"
    return TaintedChunkEnvelope(
        chunk_id=chunk.chunk_id,
        document_hash=document_hash,
        tenant_id=tenant_id,
        source_url=source_url,
        canonical_url=canonical_url,
        ingested_at=ingested_at,
        trust_level="UNTRUSTED_WEB",
        trust_classification=trust_classification,
        biba_integrity="LOW",
        can_authorize_mutation=False,
        semantic_verified_clean=verified_clean,
        semantic_gate_status=semantic_verdict.status if semantic_verdict is not None else "skipped",
        semantic_gate_provider=semantic_verdict.provider if semantic_verdict is not None else None,
        semantic_gate_score=semantic_verdict.score if semantic_verdict is not None else None,
        risk_score=min(100, max(0, int(risk_score))),
        text=chunk.text,
        chunk_index=chunk.chunk_index,
    )
