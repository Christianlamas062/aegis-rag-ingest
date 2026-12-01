"""Deterministic SHA-256 document hashing, paragraph/heading chunking, and reproducible chunk IDs."""

from __future__ import annotations

import hashlib

from aegis_rag_ingest.models import ChunkRecord


def compute_document_hash(sanitized_markdown: str) -> str:
    """Return canonical lowercase hex SHA-256 digest of cleaned Markdown content."""
    return hashlib.sha256(sanitized_markdown.encode("utf-8")).hexdigest()


def compute_chunk_id(
    tenant_id: str,
    canonical_url: str,
    document_hash: str,
    chunk_index: int,
) -> str:
    """Derive reproducible SHA-256 `chunk_id` bound to tenant, URL, document digest, and index."""
    material = f"{tenant_id}:{canonical_url}:{document_hash}:{chunk_index}"
    return hashlib.sha256(material.encode("utf-8")).hexdigest()


def _split_long_paragraph(paragraph: str, max_chars: int, overlap: int) -> list[str]:
    pieces: list[str] = []
    start = 0
    step = max(1, max_chars - overlap)
    total = len(paragraph)
    while start < total:
        end = min(total, start + max_chars)
        if end < total:
            space_idx = paragraph.rfind(" ", start + max_chars // 2, end)
            if space_idx > start:
                end = space_idx
        piece = paragraph[start:end].strip()
        if piece:
            pieces.append(piece)
        if end >= total:
            break
        start = max(start + 1, min(end - overlap, start + step))
    return pieces


def chunk_markdown(
    sanitized_markdown: str,
    *,
    tenant_id: str,
    canonical_url: str,
    document_hash: str,
    chunk_size_chars: int = 1200,
    chunk_overlap_chars: int = 150,
) -> list[ChunkRecord]:
    """Split Markdown by paragraph/heading boundaries and assign deterministic `chunk_id` values."""
    cleaned = sanitized_markdown.strip()
    if not cleaned:
        return []

    raw_blocks = [b.strip() for b in cleaned.split("\n\n") if b.strip()]
    units: list[str] = []
    for block in raw_blocks:
        if len(block) <= chunk_size_chars:
            units.append(block)
        else:
            units.extend(_split_long_paragraph(block, chunk_size_chars, chunk_overlap_chars))

    raw_chunks: list[str] = []
    current_blocks: list[str] = []
    current_len = 0

    for unit in units:
        addition = len(unit) + (2 if current_blocks else 0)
        if current_blocks and current_len + addition > chunk_size_chars:
            flushed = "\n\n".join(current_blocks).strip()
            raw_chunks.append(flushed)
            if chunk_overlap_chars > 0:
                tail = flushed[-chunk_overlap_chars:].lstrip()
                current_blocks = [tail, unit] if tail else [unit]
                current_len = len("\n\n".join(current_blocks))
            else:
                current_blocks = [unit]
                current_len = len(unit)
        else:
            current_blocks.append(unit)
            current_len += addition

    if current_blocks:
        raw_chunks.append("\n\n".join(current_blocks).strip())

    records: list[ChunkRecord] = []
    for idx, text in enumerate(raw_chunks):
        records.append(
            ChunkRecord(
                chunk_index=idx,
                chunk_id=compute_chunk_id(tenant_id, canonical_url, document_hash, idx),
                text=text,
                char_len=len(text),
            )
        )
    return records
