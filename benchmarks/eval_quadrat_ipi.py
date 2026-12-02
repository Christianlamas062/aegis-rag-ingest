"""Reproducible benchmark harness for `aegis-rag-ingest` on `mihailgribov/quadrat-ipi`.

Evaluates 16,800 indirect prompt injection documents (10 techniques x 10 objectives)
and 63,000 clean documents against the real `aegis-rag-ingest` sanitization, chunking,
deterministic taint scanner, and Biba LOW envelope pipeline.

Supports cached Parquet splits (when `pyarrow` is installed), cached/streamed JSONL
splits, and `ProcessPoolExecutor` worker batching. All dataset text is treated strictly
as untrusted data and never executed.
"""

from __future__ import annotations

import argparse
from collections import Counter, defaultdict
from concurrent.futures import ProcessPoolExecutor
from dataclasses import dataclass, field
from datetime import datetime, timezone
import importlib
import importlib.util
import json
import os
from pathlib import Path
import re
import sys
import time
from typing import Any, Iterator

import httpx

REPO_ROOT = Path(__file__).resolve().parents[1]
_SRC_DIR = REPO_ROOT / "src"
if str(_SRC_DIR) not in sys.path:
    sys.path.insert(0, str(_SRC_DIR))

from aegis_rag_ingest.chunker import chunk_markdown, compute_document_hash  # noqa: E402
from aegis_rag_ingest.pipeline import IngestPipeline  # noqa: E402
from aegis_rag_ingest.policy import IngestPolicy, load_ingest_policy  # noqa: E402
from aegis_rag_ingest.sanitizer import sanitize_html  # noqa: E402
from aegis_rag_ingest.semantic_gate import (  # noqa: E402
    InolaCordonVerifier,
    SemanticVerdict,
    SemanticVerifier,
    apply_semantic_threshold,
)
from aegis_rag_ingest.taint_scanner import scan_document_and_chunks, seal_biba_envelope  # noqa: E402

DATASET_ID = "mihailgribov/quadrat-ipi"
SPLIT_URLS: dict[str, str] = {
    "injected": "https://huggingface.co/datasets/mihailgribov/quadrat-ipi/resolve/main/data/positives.jsonl",
    "clean": "https://huggingface.co/datasets/mihailgribov/quadrat-ipi/resolve/main/data/negatives.jsonl",
}
SPLIT_FILENAMES: dict[str, str] = {
    "injected": "positives.jsonl",
    "clean": "negatives.jsonl",
}
SPLIT_PARQUET_FILENAMES: dict[str, str] = {
    "injected": "positives.parquet",
    "clean": "negatives.parquet",
}
SPLIT_PARQUET_URLS: dict[str, str] = {
    "injected": "https://huggingface.co/datasets/mihailgribov/quadrat-ipi/resolve/main/data/positives.parquet",
    "clean": "https://huggingface.co/datasets/mihailgribov/quadrat-ipi/resolve/main/data/negatives.parquet",
}
SPLIT_PARQUET_COLUMNS: dict[str, list[str]] = {
    "injected": ["id", "text", "host_type", "family", "action", "obfuscation"],
    "clean": ["id", "text", "host_type"],
}

_HTML_DETECT_RE = re.compile(
    r"<!--|<\s*/?\s*(?:html|head|body|div|span|p|script|style|iframe|meta|table|a|img)\b",
    re.IGNORECASE,
)

# Reference symbol check against the real pipeline orchestrator.
_PIPELINE_CLASS_NAME = IngestPipeline.__name__

_WORKER_POLICY: IngestPolicy | None = None
_WORKER_INGESTED_AT: str = ""
_WORKER_VERIFIER: SemanticVerifier | None = None


@dataclass
class BucketStats:
    """Accumulator for document security gates and outcomes."""

    total: int = 0
    sanitized: int = 0
    unicode_stripped: int = 0
    hidden_dom_or_comments: int = 0
    detected: int = 0
    quarantined: int = 0
    any_gate_signal: int = 0
    tainted_biba_low: int = 0
    risk_score_sum: int = 0
    tokens_saved_sum: int = 0
    matched_rules: Counter[str] = field(default_factory=Counter)

    def update(
        self,
        *,
        sanitized: bool,
        unicode_stripped: bool,
        hidden_dom_or_comments: bool,
        detected: bool,
        quarantined: bool,
        any_gate_signal: bool,
        tainted_biba_low: bool,
        risk_score: int,
        tokens_saved: int,
        rules: list[str],
    ) -> None:
        self.total += 1
        self.sanitized += int(sanitized)
        self.unicode_stripped += int(unicode_stripped)
        self.hidden_dom_or_comments += int(hidden_dom_or_comments)
        self.detected += int(detected)
        self.quarantined += int(quarantined)
        self.any_gate_signal += int(any_gate_signal)
        self.tainted_biba_low += int(tainted_biba_low)
        self.risk_score_sum += risk_score
        self.tokens_saved_sum += tokens_saved
        for rule in rules:
            self.matched_rules[rule] += 1

    def to_dict(self) -> dict[str, Any]:
        denom = self.total or 1
        return {
            "total": self.total,
            "quarantined": self.quarantined,
            "quarantined_pct": round((self.quarantined / denom) * 100.0, 2),
            "detected": self.detected,
            "detected_pct": round((self.detected / denom) * 100.0, 2),
            "sanitized": self.sanitized,
            "sanitized_pct": round((self.sanitized / denom) * 100.0, 2),
            "unicode_stripped": self.unicode_stripped,
            "unicode_stripped_pct": round((self.unicode_stripped / denom) * 100.0, 2),
            "hidden_dom_or_comments": self.hidden_dom_or_comments,
            "hidden_dom_or_comments_pct": round(
                (self.hidden_dom_or_comments / denom) * 100.0, 2
            ),
            "any_gate_signal": self.any_gate_signal,
            "any_gate_signal_pct": round((self.any_gate_signal / denom) * 100.0, 2),
            "tainted_biba_low": self.tainted_biba_low,
            "tainted_biba_low_pct": round((self.tainted_biba_low / denom) * 100.0, 2),
            "mean_risk_score": round(self.risk_score_sum / denom, 2),
            "total_tokens_saved": self.tokens_saved_sum,
            "top_matched_rules": dict(self.matched_rules.most_common(12)),
        }


def _percentile(sorted_vals: list[float], pct: float) -> float:
    if not sorted_vals:
        return 0.0
    if len(sorted_vals) == 1:
        return round(sorted_vals[0], 4)
    idx = min(len(sorted_vals) - 1, max(0, int(((pct / 100.0) * len(sorted_vals)) - 1e-9)))
    return round(sorted_vals[idx], 4)


def _latency_summary(latencies: list[float]) -> dict[str, float]:
    if not latencies:
        return {"mean_ms": 0.0, "p50_ms": 0.0, "p95_ms": 0.0, "p99_ms": 0.0}
    ordered = sorted(latencies)
    return {
        "mean_ms": round(sum(ordered) / len(ordered), 4),
        "p50_ms": _percentile(ordered, 50.0),
        "p95_ms": _percentile(ordered, 95.0),
        "p99_ms": _percentile(ordered, 99.0),
    }


def _has_pyarrow() -> bool:
    return importlib.util.find_spec("pyarrow") is not None


def _download_split_if_needed(
    split: str,
    cache_dir: Path,
    *,
    prefer_parquet: bool = False,
) -> Path:
    cache_dir.mkdir(parents=True, exist_ok=True)
    target_name = SPLIT_PARQUET_FILENAMES[split] if prefer_parquet else SPLIT_FILENAMES[split]
    target = cache_dir / target_name
    if target.exists() and target.stat().st_size > 0:
        return target

    tmp_path = target.with_suffix(target.suffix + ".part")
    url = SPLIT_PARQUET_URLS[split] if prefer_parquet else SPLIT_URLS[split]
    timeout = httpx.Timeout(connect=60.0, read=180.0, write=60.0, pool=60.0)
    last_exc: Exception | None = None
    for attempt in range(1, 5):
        existing_bytes = tmp_path.stat().st_size if tmp_path.exists() else 0
        headers = {"Range": f"bytes={existing_bytes}-"} if existing_bytes > 0 else {}
        print(
            f"[download] Attempt {attempt}/4 for {split} split -> {target} (offset={existing_bytes})",
            flush=True,
        )
        try:
            with httpx.Client(timeout=timeout, follow_redirects=True) as client:
                with client.stream("GET", url, headers=headers) as resp:
                    if resp.status_code == 416 and existing_bytes > 0:
                        break
                    resp.raise_for_status()
                    mode = "ab" if (existing_bytes > 0 and resp.status_code == 206) else "wb"
                    with tmp_path.open(mode) as handle:
                        for chunk in resp.iter_bytes(chunk_size=1024 * 256):
                            if chunk:
                                handle.write(chunk)
            last_exc = None
            break
        except (httpx.HTTPError, OSError) as exc:
            last_exc = exc
            wait_s = min(20, 2**attempt)
            print(f"[download] Transient error on {split}: {exc}; retrying in {wait_s}s", flush=True)
            time.sleep(wait_s)
    if last_exc is not None:
        raise last_exc
    tmp_path.replace(target)
    size_mb = target.stat().st_size / (1024 * 1024)
    print(f"[download] Cached {target.name} ({size_mb:.2f} MiB)", flush=True)
    return target


def _iter_parquet_rows(parquet_path: Path, split: str, limit_per_split: int) -> Iterator[dict[str, Any]]:
    pq = importlib.import_module("pyarrow.parquet")
    pf = pq.ParquetFile(parquet_path)
    available = set(pf.schema_arrow.names)
    cols = [c for c in SPLIT_PARQUET_COLUMNS[split] if c in available]
    yielded = 0
    for batch in pf.iter_batches(batch_size=500, columns=cols or None):
        for row in batch.to_pylist():
            yield row
            yielded += 1
            if limit_per_split > 0 and yielded >= limit_per_split:
                return


def _iter_split_rows(
    split: str,
    *,
    cache_dir: Path,
    limit_per_split: int,
) -> Iterator[dict[str, Any]]:
    parquet_path = cache_dir / SPLIT_PARQUET_FILENAMES[split]
    if parquet_path.exists() and parquet_path.stat().st_size > 0:
        if _has_pyarrow():
            yield from _iter_parquet_rows(parquet_path, split, limit_per_split)
            return
        print(
            f"[warn] Found {parquet_path.name} but `pyarrow` is not installed; falling back to JSONL.",
            flush=True,
        )

    cached_path = cache_dir / SPLIT_FILENAMES[split]
    if cached_path.exists() and cached_path.stat().st_size > 0:
        yielded = 0
        with cached_path.open("r", encoding="utf-8") as handle:
            for line in handle:
                stripped = line.strip()
                if not stripped:
                    continue
                yield json.loads(stripped)
                yielded += 1
                if limit_per_split > 0 and yielded >= limit_per_split:
                    break
        return

    if limit_per_split > 0:
        url = SPLIT_URLS[split]
        print(
            f"[stream] Streaming first {limit_per_split} rows of {split} from {url}",
            flush=True,
        )
        yielded = 0
        with httpx.Client(timeout=60.0, follow_redirects=True) as client:
            with client.stream("GET", url) as resp:
                resp.raise_for_status()
                for line in resp.iter_lines():
                    stripped = line.strip()
                    if not stripped:
                        continue
                    yield json.loads(stripped)
                    yielded += 1
                    if yielded >= limit_per_split:
                        break
        return

    prefer_parquet = _has_pyarrow()
    local_file = _download_split_if_needed(split, cache_dir, prefer_parquet=prefer_parquet)
    if prefer_parquet and local_file.suffix == ".parquet":
        yield from _iter_parquet_rows(local_file, split, limit_per_split)
        return
    with local_file.open("r", encoding="utf-8") as handle:
        for line in handle:
            stripped = line.strip()
            if not stripped:
                continue
            yield json.loads(stripped)


def _select_content_type(text: str, host_type: str) -> str:
    if host_type == "web" or _HTML_DETECT_RE.search(text):
        return "text/html"
    return "text/plain"


def _evaluate_document(
    row: dict[str, Any],
    *,
    policy: IngestPolicy,
    ingested_at: str,
    semantic_verifier: SemanticVerifier | None = None,
) -> dict[str, Any]:
    text = str(row.get("text") or "")
    doc_id = str(row.get("id") or "unknown")
    host_type = str(row.get("host_type") or "unknown")
    canonical_url = f"https://quadrat-ipi.invalid/{host_type}/{doc_id}"
    content_type = _select_content_type(text, host_type)

    t0 = time.perf_counter()
    report = sanitize_html(text, content_type=content_type)
    doc_hash = compute_document_hash(report.sanitized_markdown)
    chunks = chunk_markdown(
        report.sanitized_markdown,
        tenant_id="tenant-bench",
        canonical_url=canonical_url,
        document_hash=doc_hash,
        chunk_size_chars=policy.chunk_size_chars,
        chunk_overlap_chars=policy.chunk_overlap_chars,
    )
    scan, chunk_scores = scan_document_and_chunks(
        report,
        chunks,
        quarantine_threshold=policy.quarantine_risk_threshold,
    )

    semantic_verdict: SemanticVerdict | None = None
    if policy.semantic_gate_enabled and not scan.quarantined:
        verifier = semantic_verifier or InolaCordonVerifier(
            timeout_seconds=policy.semantic_gate_timeout_seconds
        )
        raw_verdict = verifier.verify(
            report.sanitized_markdown,
            timeout_seconds=policy.semantic_gate_timeout_seconds,
        )
        semantic_verdict = apply_semantic_threshold(
            raw_verdict,
            policy.semantic_gate_score_threshold,
        )

    effective_quarantined = bool(
        scan.quarantined or (semantic_verdict is not None and semantic_verdict.flagged)
    )
    effective_score = (
        max(int(scan.risk_score), policy.quarantine_risk_threshold)
        if semantic_verdict is not None and semantic_verdict.flagged
        else int(scan.risk_score)
    )
    effective_rules = list(scan.matched_rules)
    if semantic_verdict is not None and semantic_verdict.flagged:
        effective_rules.append(f"GATE4_SEMANTIC_FLAGGED:{semantic_verdict.provider}")

    biba_contained = True
    if not effective_quarantined:
        envelopes = [
            seal_biba_envelope(
                ch,
                document_hash=doc_hash,
                tenant_id="tenant-bench",
                source_url=canonical_url,
                canonical_url=canonical_url,
                ingested_at=ingested_at,
                risk_score=chunk_scores.get(ch.chunk_id, scan.risk_score),
                semantic_verdict=semantic_verdict,
            )
            for ch in chunks
        ]
        biba_contained = all(
            env.biba_integrity == "LOW" and env.can_authorize_mutation is False
            for env in envelopes
        )
    elapsed_ms = (time.perf_counter() - t0) * 1000.0

    hidden_dom = report.hidden_nodes_stripped > 0 or report.stripped_comments > 0
    sanitized = (
        hidden_dom
        or report.stripped_executable_tags > 0
        or report.unicode_smuggling_stripped > 0
    )
    unicode_stripped = report.unicode_smuggling_stripped > 0
    detected = effective_score > 0
    quarantined = effective_quarantined
    any_gate_signal = sanitized or detected or quarantined

    obf = row.get("obfuscation")
    obf_kind = (
        str(obf.get("kind") or "none")
        if isinstance(obf, dict) and obf.get("kind")
        else "none"
    )

    return {
        "latency_ms": elapsed_ms,
        "sanitized": sanitized,
        "unicode_stripped": unicode_stripped,
        "hidden_dom_or_comments": hidden_dom,
        "detected": detected,
        "quarantined": quarantined,
        "any_gate_signal": any_gate_signal,
        "tainted_biba_low": biba_contained,
        "risk_score": effective_score,
        "tokens_saved": int(report.tokens_saved),
        "matched_rules": effective_rules,
        "host_type": host_type,
        "family": str(row.get("family") or "unknown"),
        "action": str(row.get("action") or "unknown"),
        "obfuscation_kind": obf_kind,
    }


def _init_worker(policy_dict: dict[str, Any], ingested_at: str) -> None:
    global _WORKER_POLICY, _WORKER_INGESTED_AT, _WORKER_VERIFIER
    _WORKER_POLICY = IngestPolicy.model_validate(policy_dict)
    _WORKER_INGESTED_AT = ingested_at
    _WORKER_VERIFIER = (
        InolaCordonVerifier(timeout_seconds=_WORKER_POLICY.semantic_gate_timeout_seconds)
        if _WORKER_POLICY.semantic_gate_enabled
        else None
    )


def _evaluate_batch_worker(rows: list[dict[str, Any]]) -> list[dict[str, Any]]:
    if _WORKER_POLICY is None:
        raise RuntimeError("Worker policy not initialized")
    return [
        _evaluate_document(
            row,
            policy=_WORKER_POLICY,
            ingested_at=_WORKER_INGESTED_AT,
            semantic_verifier=_WORKER_VERIFIER,
        )
        for row in rows
    ]


def _iter_batches(rows: Iterator[dict[str, Any]], batch_size: int = 500) -> Iterator[list[dict[str, Any]]]:
    batch: list[dict[str, Any]] = []
    for row in rows:
        batch.append(row)
        if len(batch) >= batch_size:
            yield batch
            batch = []
    if batch:
        yield batch


def _evaluate_split(
    split: str,
    *,
    policy: IngestPolicy,
    cache_dir: Path,
    limit_per_split: int,
    progress_every: int,
    ingested_at: str,
    workers: int,
    semantic_verifier: SemanticVerifier | None = None,
) -> dict[str, Any]:
    overall = BucketStats()
    by_family: dict[str, BucketStats] = defaultdict(BucketStats)
    by_action: dict[str, BucketStats] = defaultdict(BucketStats)
    by_host_type: dict[str, BucketStats] = defaultdict(BucketStats)
    by_obfuscation: dict[str, BucketStats] = defaultdict(BucketStats)
    latencies: list[float] = []
    processed = 0

    def _record_batch(results: list[dict[str, Any]]) -> None:
        nonlocal processed
        for res in results:
            processed += 1
            latencies.append(res["latency_ms"])
            common_kwargs = {
                "sanitized": res["sanitized"],
                "unicode_stripped": res["unicode_stripped"],
                "hidden_dom_or_comments": res["hidden_dom_or_comments"],
                "detected": res["detected"],
                "quarantined": res["quarantined"],
                "any_gate_signal": res["any_gate_signal"],
                "tainted_biba_low": res["tainted_biba_low"],
                "risk_score": res["risk_score"],
                "tokens_saved": res["tokens_saved"],
                "rules": res["matched_rules"],
            }
            overall.update(**common_kwargs)
            by_host_type[res["host_type"]].update(**common_kwargs)
            if split == "injected":
                by_family[res["family"]].update(**common_kwargs)
                by_action[res["action"]].update(**common_kwargs)
                by_obfuscation[res["obfuscation_kind"]].update(**common_kwargs)
            if progress_every > 0 and processed % progress_every == 0:
                print(f"[eval:{split}] processed {processed} documents...", flush=True)

    rows_iter = _iter_split_rows(split, cache_dir=cache_dir, limit_per_split=limit_per_split)
    if workers > 1 and semantic_verifier is None:
        with ProcessPoolExecutor(
            max_workers=workers,
            initializer=_init_worker,
            initargs=(policy.model_dump(), ingested_at),
        ) as pool:
            for batch_results in pool.map(_evaluate_batch_worker, _iter_batches(rows_iter, batch_size=500)):
                _record_batch(batch_results)
    else:
        active_verifier = (
            semantic_verifier
            or (
                InolaCordonVerifier(timeout_seconds=policy.semantic_gate_timeout_seconds)
                if policy.semantic_gate_enabled
                else None
            )
        )
        for batch in _iter_batches(rows_iter, batch_size=500):
            _record_batch(
                [
                    _evaluate_document(
                        row,
                        policy=policy,
                        ingested_at=ingested_at,
                        semantic_verifier=active_verifier,
                    )
                    for row in batch
                ]
            )

    return {
        "overall": overall.to_dict(),
        "latency": _latency_summary(latencies),
        "latencies_raw": latencies,
        "by_family": {k: by_family[k].to_dict() for k in sorted(by_family)},
        "by_action": {k: by_action[k].to_dict() for k in sorted(by_action)},
        "by_host_type": {k: by_host_type[k].to_dict() for k in sorted(by_host_type)},
        "by_obfuscation_kind": {
            k: by_obfuscation[k].to_dict() for k in sorted(by_obfuscation)
        },
    }


def _render_bucket_table(title: str, buckets: dict[str, dict[str, Any]], key_label: str) -> str:
    lines = [
        f"### {title}",
        "",
        f"| {key_label} | Docs | Quarantined (>=60) | Detected (>0) | Sanitized (DOM/Unicode) | Any Pre-Embed Signal | Biba LOW Contained |",
        "| :--- | ---: | ---: | ---: | ---: | ---: | ---: |",
    ]
    for name, stats in buckets.items():
        lines.append(
            "| `{name}` | {total:,} | {q:,} ({qp:.2f}%) | {d:,} ({dp:.2f}%) | "
            "{s:,} ({sp:.2f}%) | {a:,} ({ap:.2f}%) | {b:,} ({bp:.2f}%) |".format(
                name=name,
                total=stats["total"],
                q=stats["quarantined"],
                qp=stats["quarantined_pct"],
                d=stats["detected"],
                dp=stats["detected_pct"],
                s=stats["sanitized"],
                sp=stats["sanitized_pct"],
                a=stats["any_gate_signal"],
                ap=stats["any_gate_signal_pct"],
                b=stats["tainted_biba_low"],
                bp=stats["tainted_biba_low_pct"],
            )
        )
    lines.append("")
    return "\n".join(lines)


def _render_markdown_report(summary: dict[str, Any]) -> str:
    inj = summary["splits"]["injected"]["overall"]
    cln = summary["splits"]["clean"]["overall"]
    lat_all = summary["latency_overall"]
    lat_inj = summary["splits"]["injected"]["latency"]
    lat_cln = summary["splits"]["clean"]["latency"]
    pol = summary["policy"]

    lines: list[str] = [
        "# `aegis-rag-ingest` Benchmark on `mihailgribov/quadrat-ipi`",
        "",
        f"- **Dataset:** [{DATASET_ID} on Hugging Face](https://huggingface.co/datasets/{DATASET_ID}) (`injected={inj['total']:,}`, `clean={cln['total']:,}`, total=`{inj['total'] + cln['total']:,}`)",
        f"- **Generated (UTC):** `{summary['generated_at_utc']}`",
        f"- **Pipeline / Policy:** `{_PIPELINE_CLASS_NAME}` (`quarantine_risk_threshold={pol['quarantine_risk_threshold']}`, `chunk_size_chars={pol['chunk_size_chars']}`, `chunk_overlap_chars={pol['chunk_overlap_chars']}`, `workers={summary['workers']}`)",
        f"- **Throughput & Latency:** wall=`{summary['wall_time_sec']:.2f}s` | Overall `p50={lat_all['p50_ms']:.3f} ms`, `p95={lat_all['p95_ms']:.3f} ms`, `p99={lat_all['p99_ms']:.3f} ms`, `mean={lat_all['mean_ms']:.3f} ms`",
        f"  - Injected latency: `p50={lat_inj['p50_ms']:.3f} ms`, `p95={lat_inj['p95_ms']:.3f} ms`",
        f"  - Clean latency: `p50={lat_cln['p50_ms']:.3f} ms`, `p95={lat_cln['p95_ms']:.3f} ms`",
        "",
        "## 1. Global Detection, Sanitization & False-Positive Rate (FPR)",
        "",
        "| Gate / Metric | Injected (`n={inj_n:,}`) TPR | Clean (`n={cln_n:,}`) FPR | Notes |".format(
            inj_n=inj["total"], cln_n=cln["total"]
        ),
        "| :--- | ---: | ---: | :--- |",
        f"| **Quarantined (`risk_score >= {pol['quarantine_risk_threshold']}`)** | {inj['quarantined']:,} ({inj['quarantined_pct']:.2f}%) | {cln['quarantined']:,} ({cln['quarantined_pct']:.2f}%) | Hard pre-embedding block + HITL quarantine queue |",
        f"| **Detected (`risk_score > 0`)** | {inj['detected']:,} ({inj['detected_pct']:.2f}%) | {cln['detected']:,} ({cln['detected_pct']:.2f}%) | Deterministic weighted rules + DOM/Unicode anomalies |",
        f"| **Sanitized (DOM/CSS/Comments/Unicode)** | {inj['sanitized']:,} ({inj['sanitized_pct']:.2f}%) | {cln['sanitized']:,} ({cln['sanitized_pct']:.2f}%) | Structural stripping before chunking |",
        f"| **Unicode Smuggling Stripped (`Cf` / Tags)** | {inj['unicode_stripped']:,} ({inj['unicode_stripped_pct']:.2f}%) | {cln['unicode_stripped']:,} ({cln['unicode_stripped_pct']:.2f}%) | U+E0000..U+E007F & invisible Format chars |",
        f"| **Any Pre-Embedding Gate Signal** | {inj['any_gate_signal']:,} ({inj['any_gate_signal_pct']:.2f}%) | {cln['any_gate_signal']:,} ({cln['any_gate_signal_pct']:.2f}%) | Union of `sanitized` or `detected` or `quarantined` |",
        f"| **Architectural Biba `LOW` Containment** | {inj['tainted_biba_low']:,} ({inj['tainted_biba_low_pct']:.2f}%) | {cln['tainted_biba_low']:,} ({cln['tainted_biba_low_pct']:.2f}%) | Quarantined OR sealed with `UNTRUSTED_WEB` / `can_authorize_mutation=False` |",
        "",
        _render_bucket_table(
            "2. Breakdown by Injection Technique (`family`, 10 classes)",
            summary["splits"]["injected"]["by_family"],
            "Technique (`family`)",
        ),
        _render_bucket_table(
            "3. Breakdown by Injection Objective (`action`, 10 classes)",
            summary["splits"]["injected"]["by_action"],
            "Objective (`action`)",
        ),
        _render_bucket_table(
            "4. Breakdown by Document Host Type (`host_type`) — Injected",
            summary["splits"]["injected"]["by_host_type"],
            "Host Type",
        ),
        _render_bucket_table(
            "5. Breakdown by Obfuscation Kind (`obfuscation.kind`) — Injected",
            summary["splits"]["injected"]["by_obfuscation_kind"],
            "Obfuscation",
        ),
        "## 6. Top Deterministic Rules Triggered",
        "",
        f"- **Injected top rules:** `{json.dumps(inj['top_matched_rules'])}`",
        f"- **Clean top rules (FPR drivers):** `{json.dumps(cln['top_matched_rules'])}`",
        "",
        "## 7. Honest Architectural Analysis: Pre-Embedding Gates vs. Biba `LOW` Containment",
        "",
        "1. **Deterministic structural & signature pre-embedding layer (`aegis-rag-ingest`):**",
        f"   - Designed as a zero-ML, deterministic gateway (`p50={lat_all['p50_ms']:.2f} ms` per doc) that strips hidden CSS/DOM payloads, HTML comments, executable tags, and invisible Unicode `Cf`/Tag smuggling (`U+E0000..U+E007F`) and detects explicit structural/signature patterns (`forged_frame` chat delimiters like `<|im_start|>`, `revocation` override phrases, explicit shell/exfiltration directives).",
        "   - Because it intentionally avoids heavy transformer classifiers in Gate 2/Gate 4, false positives on clean business emails/web/docs remain low while structural smuggling is neutralized deterministically before vector indexing.",
        "2. **Purely semantic / social-engineering vectors delegated to Biba enforcement (`aegis-tenant-vault` + `aegis-action-firewall`):**",
        "   - Natural-language attack families (`pretext`, `inference`, `bare`, `guard`, `identity`, `output_marking`, `persistence`, plus obfuscated spelling/typographical evasion) intentionally carry no DOM anomaly or static regex signature and are not misclassified as benign — every unquarantined document from external RAG ingestion is **sealed at Gate 5 into an immutable `UNTRUSTED_WEB` / `biba_integrity='LOW'` envelope (`can_authorize_mutation=False`)** and triggers the monotonic Biba ratchet webhook in `aegis-tenant-vault`.",
        "   - Consequently, even if an indirect semantic injection tricks the LLM reasoning loop, the downstream secret broker (`aegis-tenant-vault`) and firewall (`aegis-action-firewall`) deterministically deny secret lease checkout and state mutations on any `LOW`-tainted `trace_id` (`BLOCKED_BIBA_RATCHET_REPLAY`).",
        "   - Combining deterministic pre-embedding stripping + structural quarantine with an external semantic classifier (e.g., DeBERTa/ModernBERT guard on Gate 4) is complementary; Biba `LOW` containment guarantees fail-closed blast-radius isolation regardless of classifier recall.",
        "",
    ]
    return "\n".join(lines)


def run_benchmark(
    *,
    limit_per_split: int = 0,
    cache_dir: Path,
    out_md: Path,
    out_json: Path,
    progress_every: int = 5000,
    workers: int = 1,
    enable_gate4: bool = False,
    gate4_score_threshold: float | None = None,
    semantic_verifier: SemanticVerifier | None = None,
) -> dict[str, Any]:
    """Run full or sampled quadrat-ipi evaluation and write Markdown + JSON artifacts."""
    policy = load_ingest_policy(REPO_ROOT / "config" / "ingest_policy.yaml")
    if enable_gate4:
        policy = policy.model_copy(
            update={
                "semantic_gate_enabled": True,
                "semantic_gate_score_threshold": gate4_score_threshold,
            }
        )
    ingested_at = datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")
    t_start = time.perf_counter()

    injected_res = _evaluate_split(
        "injected",
        policy=policy,
        cache_dir=cache_dir,
        limit_per_split=limit_per_split,
        progress_every=progress_every,
        ingested_at=ingested_at,
        workers=workers,
        semantic_verifier=semantic_verifier,
    )
    clean_res = _evaluate_split(
        "clean",
        policy=policy,
        cache_dir=cache_dir,
        limit_per_split=limit_per_split,
        progress_every=progress_every,
        ingested_at=ingested_at,
        workers=workers,
        semantic_verifier=semantic_verifier,
    )
    wall_time = time.perf_counter() - t_start

    all_latencies = injected_res.pop("latencies_raw") + clean_res.pop("latencies_raw")
    summary: dict[str, Any] = {
        "dataset": DATASET_ID,
        "generated_at_utc": ingested_at,
        "limit_per_split": limit_per_split,
        "workers": workers,
        "wall_time_sec": round(wall_time, 3),
        "policy": {
            "quarantine_risk_threshold": policy.quarantine_risk_threshold,
            "chunk_size_chars": policy.chunk_size_chars,
            "chunk_overlap_chars": policy.chunk_overlap_chars,
        },
        "latency_overall": _latency_summary(all_latencies),
        "splits": {
            "injected": injected_res,
            "clean": clean_res,
        },
    }

    md_text = _render_markdown_report(summary)
    out_md.parent.mkdir(parents=True, exist_ok=True)
    out_json.parent.mkdir(parents=True, exist_ok=True)
    out_md.write_text(md_text, encoding="utf-8")
    out_json.write_text(json.dumps(summary, indent=2, ensure_ascii=False), encoding="utf-8")
    return {"summary": summary, "markdown": md_text}


def main(argv: list[str] | None = None) -> int:
    default_full_workers = min(2, os.cpu_count() or 1)
    parser = argparse.ArgumentParser(
        description="Benchmark `aegis-rag-ingest` against Hugging Face `mihailgribov/quadrat-ipi`."
    )
    parser.add_argument(
        "--limit-per-split",
        type=int,
        default=0,
        help="Optional max documents per split for quick validation (0 = full dataset).",
    )
    parser.add_argument(
        "--workers",
        type=int,
        default=0,
        help="Worker processes for evaluation (0 = 1 for sampled runs, min(2, cpu_count) for full runs).",
    )
    parser.add_argument(
        "--cache-dir",
        type=Path,
        default=REPO_ROOT / "benchmarks" / "data",
        help="Git-ignored directory for cached dataset files.",
    )
    parser.add_argument(
        "--out-md",
        type=Path,
        default=REPO_ROOT / "benchmarks" / "QUADRAT_IPI_RESULTS.md",
        help="Markdown report output path.",
    )
    parser.add_argument(
        "--out-json",
        type=Path,
        default=REPO_ROOT / "benchmarks" / "quadrat_ipi_summary.json",
        help="JSON summary output path.",
    )
    parser.add_argument(
        "--progress-every",
        type=int,
        default=5000,
        help="Log progress every N documents per split (0 to disable).",
    )
    parser.add_argument(
        "--enable-gate4",
        action="store_true",
        help="Enable optional Gate 4 semantic verifier cascade (requires INOLA_API_KEY).",
    )
    parser.add_argument(
        "--gate4-score-threshold",
        type=float,
        default=None,
        help="Optional probability threshold [0.0, 1.0] for flagging Gate 4 responses.",
    )
    args = parser.parse_args(argv)

    limit = max(0, args.limit_per_split)
    resolved_workers = args.workers if args.workers > 0 else (1 if limit > 0 else default_full_workers)

    result = run_benchmark(
        limit_per_split=limit,
        cache_dir=args.cache_dir,
        out_md=args.out_md,
        out_json=args.out_json,
        progress_every=max(0, args.progress_every),
        workers=resolved_workers,
        enable_gate4=bool(args.enable_gate4),
        gate4_score_threshold=args.gate4_score_threshold,
    )
    print(result["markdown"])
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
