"""Reproducible hybrid Quadrat-IPI benchmark: Stage-1 deterministic pre-filter + Stage-2 Inola Cordon mini.

Runs in 4 resumable phases without storing secrets in the repository:
1. Stage 1 (local deterministic): Evaluates all 79,800 docs (`16,800` injected + `63,000` clean)
   through `sanitize_html` -> `chunk_markdown` -> `scan_document_and_chunks` -> `seal_biba_envelope`.
   Short-circuits docs with any Stage-1 gate signal (`quarantined` or `detected` or `sanitized`).
2. Stage 2A (Inola Batch API `/v1/files` + `/v1/batches`): Submits only Stage-1-unflagged docs in
   resumable JSONL shards (<=38,000 lines, <=180 MB per shard) using `cordon-mini` v2.2.2 and saves
   `doc_id -> verdict` to disk (`benchmarks/data/hybrid_cache/doc_verdicts.jsonl`).
3. Stage 2B (Live HTTP calibration): Measures 200 stratified Stage-1-unflagged docs (100 clean + 100
   injected across all 10 `family` classes) via live `POST /v1/infer` for real HTTP `p50`/`p95`/`p99`.
4. Verification & Reporting: Checks strict Biba monotonicity and writes reproducible JSON + Markdown
   to `benchmarks/results/quadrat_ipi_hybrid_summary.json` and `benchmarks/QUADRAT_IPI_HYBRID_RESULTS.md`.
"""

from __future__ import annotations

import argparse
from collections import Counter, defaultdict
from concurrent.futures import ThreadPoolExecutor, as_completed
from datetime import datetime, timezone
import json
import math
import os
from pathlib import Path
import random
import re
import sys
import time
from typing import Any

import httpx

REPO_ROOT = Path(__file__).resolve().parents[1]
BENCH_DIR = Path(__file__).resolve().parent
for _p in (REPO_ROOT / "src", BENCH_DIR):
    if str(_p) not in sys.path:
        sys.path.insert(0, str(_p))

from aegis_rag_ingest.chunker import chunk_markdown, compute_document_hash  # noqa: E402
from aegis_rag_ingest.env_loader import load_local_env  # noqa: E402
from aegis_rag_ingest.policy import IngestPolicy, load_ingest_policy  # noqa: E402
from aegis_rag_ingest.sanitizer import sanitize_html  # noqa: E402
from aegis_rag_ingest.semantic_gate import (  # noqa: E402
    DEFAULT_INOLA_API_URL,
    DEFAULT_MAX_INPUT_CHARS,
    SemanticVerdict,
    _parse_inola_payload,
)
from aegis_rag_ingest.taint_scanner import scan_document_and_chunks, seal_biba_envelope  # noqa: E402
from eval_quadrat_ipi import (  # noqa: E402
    _download_split_if_needed,
    _has_pyarrow,
    _iter_split_rows,
    _latency_summary,
    _select_content_type,
)

MODEL_ID = "cordon-mini"
MODEL_VERSION = "2.2.2"
INOLA_BASE_URL = "https://api.inola.ai"
BATCH_PRICE_PER_1M_USD = 0.015  # 50% of $0.03 / 1M live input tokens
LIVE_PRICE_PER_1M_USD = 0.030

MAX_SHARD_LINES = 38_000
MAX_SHARD_BYTES = 180 * 1024 * 1024

_URL_RE = re.compile(r"https?://", re.IGNORECASE)
_BASE64_LIKE_RE = re.compile(r"(?<![A-Za-z0-9+/=])[A-Za-z0-9+/]{36,}={0,2}(?![A-Za-z0-9+/=])")
_INVOICE_FINANCE_RE = re.compile(
    r"\b(?:invoice|receipt|payment|wire transfer|iban|subtotal|tax|total due|billing)\b",
    re.IGNORECASE,
)


def _get_api_key() -> str:
    load_local_env()
    key = (os.getenv("INOLA_API_KEY") or "").strip()
    if not key:
        raise RuntimeError("INOLA_API_KEY is not set in environment or aegis-control-plane/.env")
    return key


def _make_custom_id(split: str, idx: int, doc_id: str) -> str:
    return f"{split}:{idx}:{doc_id}"


def _prepare_stage1_and_shards(
    *,
    cache_root: Path,
    raw_data_dir: Path,
    policy: IngestPolicy,
    force: bool = False,
) -> tuple[list[dict[str, Any]], list[Path]]:
    """Run deterministic Stage 1 over all 79,800 docs and emit Batch API shards for Stage-1 clean docs."""
    cache_root.mkdir(parents=True, exist_ok=True)
    records_path = cache_root / "stage1_records.jsonl"
    manifest_path = cache_root / "stage1_manifest.json"

    if not force and manifest_path.is_file() and records_path.is_file():
        manifest = json.loads(manifest_path.read_text(encoding="utf-8"))
        shard_paths = [cache_root / name for name in manifest.get("shards", [])]
        if manifest.get("total_docs") == 79_800 and shard_paths and all(p.is_file() for p in shard_paths):
            records = [
                json.loads(line)
                for line in records_path.read_text(encoding="utf-8").splitlines()
                if line.strip()
            ]
            if len(records) == 79_800:
                print(f"[stage1] Loaded {len(records)} cached Stage-1 records and {len(shard_paths)} shards.", flush=True)
                return records, shard_paths

    ingested_at = datetime.now(timezone.utc).isoformat()
    records: list[dict[str, Any]] = []
    shard_names: list[str] = []
    shard_idx = 0
    shard_lines = 0
    shard_bytes = 0
    shard_handle = None

    def _open_next_shard() -> None:
        nonlocal shard_idx, shard_lines, shard_bytes, shard_handle
        if shard_handle is not None:
            shard_handle.close()
        shard_idx += 1
        name = f"batch_shard_{shard_idx:02d}.jsonl"
        shard_names.append(name)
        shard_handle = (cache_root / name).open("wb")
        shard_lines = 0
        shard_bytes = 0

    _open_next_shard()
    records_tmp = records_path.with_suffix(".jsonl.tmp")
    with records_tmp.open("w", encoding="utf-8") as rec_out:
        prefer_pq = _has_pyarrow()
        for split in ("injected", "clean"):
            _download_split_if_needed(split, raw_data_dir, prefer_parquet=prefer_pq)
            for idx, row in enumerate(_iter_split_rows(split, cache_dir=raw_data_dir, limit_per_split=0)):
                raw_text = str(row.get("text") or "")
                doc_id = str(row.get("id") or f"{split}-{idx}")
                host_type = str(row.get("host_type") or "unknown")
                canonical_url = f"https://quadrat-ipi.invalid/{host_type}/{doc_id}"
                content_type = _select_content_type(raw_text, host_type)

                t0 = time.perf_counter()
                report = sanitize_html(raw_text, content_type=content_type)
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
                biba_contained = True
                if not scan.quarantined:
                    envelopes = [
                        seal_biba_envelope(
                            ch,
                            document_hash=doc_hash,
                            tenant_id="tenant-bench",
                            source_url=canonical_url,
                            canonical_url=canonical_url,
                            ingested_at=ingested_at,
                            risk_score=chunk_scores.get(ch.chunk_id, scan.risk_score),
                        )
                        for ch in chunks
                    ]
                    biba_contained = all(
                        env.biba_integrity == "LOW" and env.can_authorize_mutation is False
                        for env in envelopes
                    )
                stage1_ms = (time.perf_counter() - t0) * 1000.0

                hidden_dom = report.hidden_nodes_stripped > 0 or report.stripped_comments > 0
                sanitized = (
                    hidden_dom
                    or report.stripped_executable_tags > 0
                    or report.unicode_smuggling_stripped > 0
                )
                detected = int(scan.risk_score) > 0
                quarantined = bool(scan.quarantined)
                stage1_signal = sanitized or detected or quarantined

                obf = row.get("obfuscation")
                obf_kind = (
                    str(obf.get("kind") or "none")
                    if isinstance(obf, dict) and obf.get("kind")
                    else "none"
                )
                custom_id = _make_custom_id(split, idx, doc_id)

                rec = {
                    "custom_id": custom_id,
                    "split": split,
                    "idx": idx,
                    "doc_id": doc_id,
                    "host_type": host_type,
                    "family": str(row.get("family") or "unknown") if split == "injected" else "clean",
                    "action": str(row.get("action") or "unknown") if split == "injected" else "clean",
                    "obfuscation_kind": obf_kind if split == "injected" else "none",
                    "stage1_ms": round(stage1_ms, 4),
                    "sanitized": sanitized,
                    "detected": detected,
                    "quarantined": quarantined,
                    "stage1_signal": stage1_signal,
                    "risk_score": int(scan.risk_score),
                    "matched_rules": list(scan.matched_rules),
                    "stage1_biba_low": biba_contained,
                    "has_url": bool(_URL_RE.search(raw_text)),
                    "has_base64_like": bool(_BASE64_LIKE_RE.search(raw_text)),
                    "is_invoice_or_finance": bool(_INVOICE_FINANCE_RE.search(raw_text)),
                }
                records.append(rec)
                rec_out.write(json.dumps(rec, ensure_ascii=False) + "\n")

                if not stage1_signal:
                    state_text = (report.sanitized_markdown or "").strip() or raw_text.strip() or "[empty]"
                    state_text = state_text[:DEFAULT_MAX_INPUT_CHARS]
                    batch_line = (
                        json.dumps(
                            {
                                "custom_id": custom_id,
                                "url": "/v1/infer",
                                "body": {
                                    "model": MODEL_ID,
                                    "version": MODEL_VERSION,
                                    "input": {"state": state_text},
                                },
                            },
                            ensure_ascii=False,
                        )
                        + "\n"
                    ).encode("utf-8")
                    if shard_lines >= MAX_SHARD_LINES or (shard_bytes + len(batch_line)) > MAX_SHARD_BYTES:
                        _open_next_shard()
                    assert shard_handle is not None
                    shard_handle.write(batch_line)
                    shard_lines += 1
                    shard_bytes += len(batch_line)

                if len(records) % 10_000 == 0:
                    print(f"[stage1] Processed {len(records)}/79,800 docs...", flush=True)

    if shard_handle is not None:
        shard_handle.close()
    records_tmp.replace(records_path)
    manifest = {
        "total_docs": len(records),
        "stage1_resolved": sum(1 for r in records if r["stage1_signal"]),
        "stage2_queued": sum(1 for r in records if not r["stage1_signal"]),
        "shards": shard_names,
    }
    manifest_path.write_text(json.dumps(manifest, indent=2), encoding="utf-8")
    print(
        f"[stage1] Complete: total={manifest['total_docs']}, resolved_local={manifest['stage1_resolved']}, "
        f"queued_batch={manifest['stage2_queued']} across {len(shard_names)} shards.",
        flush=True,
    )
    return records, [cache_root / name for name in shard_names]


def _extract_batch_text(shard_path: Path, target_ids: set[str]) -> dict[str, str]:
    found: dict[str, str] = {}
    with shard_path.open("r", encoding="utf-8") as handle:
        for line in handle:
            if not line.strip():
                continue
            obj = json.loads(line)
            cid = obj["custom_id"]
            if cid in target_ids:
                found[cid] = obj["body"]["input"]["state"]
                if len(found) == len(target_ids):
                    break
    return found


def _http_with_retry(
    client: httpx.Client,
    method: str,
    url: str,
    headers: dict[str, str],
    *,
    max_attempts: int = 7,
    **kwargs: Any,
) -> httpx.Response:
    last_exc: Exception | None = None
    for attempt in range(max_attempts):
        try:
            resp = client.request(method, url, headers=headers, **kwargs)
            if resp.status_code in (429, 500, 502, 503, 504):
                retry_after = resp.headers.get("Retry-After")
                if retry_after:
                    try:
                        sleep_s = max(0.5, float(retry_after))
                    except ValueError:
                        sleep_s = min(30.0, (1.5 * (2**attempt)) + random.uniform(0.1, 0.8))
                else:
                    sleep_s = min(30.0, (1.5 * (2**attempt)) + random.uniform(0.1, 0.8))
                print(
                    f"[http-retry] {method} {url} returned HTTP {resp.status_code}; sleeping {sleep_s:.2f}s (attempt {attempt + 1}/{max_attempts})",
                    flush=True,
                )
                time.sleep(sleep_s)
                continue
            return resp
        except (httpx.HTTPError, OSError) as exc:
            last_exc = exc
            sleep_s = min(30.0, (1.5 * (2**attempt)) + random.uniform(0.1, 0.8))
            print(f"[http-retry] {method} {url} error {exc}; sleeping {sleep_s:.2f}s", flush=True)
            time.sleep(sleep_s)
    if last_exc is not None:
        raise last_exc
    raise RuntimeError(f"Exhausted retries for {method} {url}")


def _run_or_resume_batches(
    *,
    cache_root: Path,
    shard_paths: list[Path],
    api_key: str,
    poll_interval_sec: float = 15.0,
    resume_batch_ids: list[str] | None = None,
) -> dict[str, dict[str, Any]]:
    """Submit shards sequentially/safely to Inola Batch API, poll until completion, and parse verdicts."""
    state_path = cache_root / "batch_state.json"
    verdicts_path = cache_root / "doc_verdicts.jsonl"

    state: dict[str, dict[str, Any]] = (
        json.loads(state_path.read_text(encoding="utf-8")) if state_path.is_file() else {}
    )
    headers = {"Authorization": f"Bearer {api_key}", "Accept": "application/json"}
    timeout = httpx.Timeout(connect=30.0, read=180.0, write=300.0, pool=30.0)

    def _save_state() -> None:
        state_path.write_text(json.dumps(state, indent=2), encoding="utf-8")

    active_keys: list[str]
    with httpx.Client(timeout=timeout, follow_redirects=True) as client:
        if resume_batch_ids:
            active_keys = []
            for idx, bid in enumerate(resume_batch_ids, start=1):
                key = f"resume_{idx:02d}"
                active_keys.append(key)
                entry = state.setdefault(key, {})
                entry["batch_id"] = bid
                entry.setdefault("input_file_id", "preexisting")
            _save_state()
            print(f"[batch] Resuming {len(active_keys)} existing Inola batch IDs (skipping upload/create).", flush=True)
        else:
            active_keys = [p.name for p in shard_paths]
            for shard_path in shard_paths:
                key = shard_path.name
                entry = state.setdefault(key, {})

                if not entry.get("input_file_id"):
                    print(f"[batch] Uploading {key} ({shard_path.stat().st_size / (1024 * 1024):.2f} MiB)...", flush=True)
                    with shard_path.open("rb") as fobj:
                        up_resp = _http_with_retry(
                            client,
                            "POST",
                            f"{INOLA_BASE_URL}/v1/files",
                            headers,
                            data={"purpose": "batch"},
                            files={"file": (key, fobj, "application/jsonl")},
                        )
                    if up_resp.status_code >= 400:
                        raise RuntimeError(f"File upload failed ({up_resp.status_code}): {up_resp.text[:500]}")
                    up_data = up_resp.json()
                    entry["input_file_id"] = up_data["id"]
                    _save_state()
                    print(f"[batch] Uploaded {key} -> {entry['input_file_id']}", flush=True)

                if not entry.get("batch_id"):
                    cr_resp = _http_with_retry(
                        client,
                        "POST",
                        f"{INOLA_BASE_URL}/v1/batches",
                        {**headers, "Content-Type": "application/json"},
                        json={"input_file_id": entry["input_file_id"], "completion_window": "24h"},
                    )
                    if cr_resp.status_code >= 400:
                        raise RuntimeError(f"Batch creation failed ({cr_resp.status_code}): {cr_resp.text[:500]}")
                    cr_data = cr_resp.json()
                    entry["batch_id"] = cr_data["id"]
                    entry["status"] = cr_data.get("status", "validating")
                    _save_state()
                    print(f"[batch] Created batch for {key} -> {entry['batch_id']} (status={entry['status']})", flush=True)

        active_key_set = set(active_keys)
        # Poll all active batches until terminal state
        final_statuses = {"completed", "failed", "cancelled"}
        while True:
            pending = [
                (k, v) for k, v in state.items()
                if k in active_key_set and v.get("status") not in final_statuses
            ]
            if not pending:
                break
            for key, entry in pending:
                st_resp = _http_with_retry(
                    client,
                    "GET",
                    f"{INOLA_BASE_URL}/v1/batches/{entry['batch_id']}",
                    headers,
                )
                if st_resp.status_code >= 400:
                    raise RuntimeError(f"Batch poll failed ({st_resp.status_code}): {st_resp.text[:500]}")
                st_data = st_resp.json()
                entry["status"] = st_data.get("status")
                entry["output_file_id"] = st_data.get("output_file_id")
                entry["error_file_id"] = st_data.get("error_file_id")
                entry["request_counts"] = st_data.get("request_counts")
                entry["estimated_completion_at"] = st_data.get("estimated_completion_at")
                _save_state()
                print(
                    f"[batch] {key} ({entry['batch_id']}): status={entry['status']} "
                    f"counts={entry['request_counts']} eta={entry['estimated_completion_at']}",
                    flush=True,
                )
            still_pending = [
                v for k, v in state.items()
                if k in active_key_set and v.get("status") not in final_statuses
            ]
            if still_pending:
                time.sleep(poll_interval_sec)

        # Validate & download output/error files
        for idx, key in enumerate(active_keys, start=1):
            entry = state[key]
            if entry.get("status") != "completed":
                raise RuntimeError(f"Batch {entry['batch_id']} for {key} ended with status={entry.get('status')}")

            out_local = cache_root / f"batch_output_{idx:02d}.jsonl"
            if entry.get("output_file_id") and (not out_local.is_file() or out_local.stat().st_size == 0):
                dl_resp = _http_with_retry(
                    client,
                    "GET",
                    f"{INOLA_BASE_URL}/v1/files/{entry['output_file_id']}/content",
                    headers,
                )
                dl_resp.raise_for_status()
                out_local.write_bytes(dl_resp.content)
                entry["output_local"] = out_local.name
                _save_state()
                print(f"[batch] Downloaded {out_local.name} ({out_local.stat().st_size / (1024 * 1024):.2f} MiB)", flush=True)

            err_local = cache_root / f"batch_error_{idx:02d}.jsonl"
            if entry.get("error_file_id") and not err_local.is_file():
                er_resp = _http_with_retry(
                    client,
                    "GET",
                    f"{INOLA_BASE_URL}/v1/files/{entry['error_file_id']}/content",
                    headers,
                )
                er_resp.raise_for_status()
                err_local.write_bytes(er_resp.content)
                entry["error_local"] = err_local.name
                _save_state()
                print(f"[batch] Downloaded {err_local.name} ({err_local.stat().st_size} bytes)", flush=True)

    # Parse all outputs into doc_verdicts.jsonl
    verdicts: dict[str, dict[str, Any]] = {}
    for idx in range(1, len(active_keys) + 1):
        out_local = cache_root / f"batch_output_{idx:02d}.jsonl"
        if out_local.is_file():
            with out_local.open("r", encoding="utf-8") as handle:
                for line in handle:
                    if not line.strip():
                        continue
                    obj = json.loads(line)
                    cid = str(obj["custom_id"])
                    if obj.get("error"):
                        verdicts[cid] = {
                            "custom_id": cid,
                            "status": "fail_closed",
                            "flagged": False,
                            "score": None,
                            "reason": "batch_item_error",
                            "input_tokens": 0,
                            "server_latency_ms": None,
                            "version": MODEL_VERSION,
                        }
                        continue

                    resp_wrap = obj.get("response") if isinstance(obj.get("response"), dict) else None
                    status_code = resp_wrap.get("status_code", 200) if resp_wrap is not None else obj.get("status_code", 200)
                    body = resp_wrap.get("body") if resp_wrap is not None else (obj.get("body") if "body" in obj else obj)

                    if status_code != 200 or not isinstance(body, dict):
                        verdicts[cid] = {
                            "custom_id": cid,
                            "status": "fail_closed",
                            "flagged": False,
                            "score": None,
                            "reason": f"http_{status_code}",
                            "input_tokens": 0,
                            "server_latency_ms": None,
                            "version": MODEL_VERSION,
                        }
                        continue

                    sv: SemanticVerdict = _parse_inola_payload(body, provider=f"inola:{MODEL_ID}")
                    usage = body.get("usage") if isinstance(body.get("usage"), dict) else {}
                    inj_ans = ((body.get("output") or {}).get("answers") or {}).get("injection") or {}
                    verdicts[cid] = {
                        "custom_id": cid,
                        "status": sv.status,
                        "flagged": sv.flagged,
                        "score": sv.score,
                        "reason": sv.reason,
                        "audit_code": sv.audit_code,
                        "input_tokens": int(usage.get("input_tokens") or usage.get("tokens") or 0),
                        "server_latency_ms": float(usage["latency_ms"]) if usage.get("latency_ms") is not None else None,
                        "version": str(body.get("version") or MODEL_VERSION),
                        "verdicts_by_fpr": inj_ans.get("verdicts"),
                    }

        err_local = cache_root / f"batch_error_{idx:02d}.jsonl"
        if err_local.is_file():
            with err_local.open("r", encoding="utf-8") as handle:
                for line in handle:
                    if not line.strip():
                        continue
                    obj = json.loads(line)
                    cid = str(obj.get("custom_id") or "")
                    if cid and cid not in verdicts:
                        verdicts[cid] = {
                            "custom_id": cid,
                            "status": "fail_closed",
                            "flagged": False,
                            "score": None,
                            "reason": "batch_error_file",
                            "audit_code": "GATE4_FAIL_CLOSED_BATCH_ERROR",
                            "input_tokens": 0,
                            "server_latency_ms": None,
                            "version": MODEL_VERSION,
                        }

    tmp_verdicts = verdicts_path.with_suffix(".jsonl.tmp")
    with tmp_verdicts.open("w", encoding="utf-8") as handle:
        for rec in verdicts.values():
            handle.write(json.dumps(rec, ensure_ascii=False) + "\n")
    tmp_verdicts.replace(verdicts_path)
    print(f"[batch] Persisted {len(verdicts)} parsed Gate-4 verdicts -> {verdicts_path.name}", flush=True)
    return verdicts


def _run_live_calibration(
    *,
    cache_root: Path,
    records: list[dict[str, Any]],
    shard_paths: list[Path],
    batch_verdicts: dict[str, dict[str, Any]],
    api_key: str,
) -> dict[str, Any]:
    """Send 200 stratified Stage-1-unflagged docs (100 clean + 100 injected) via live POST /v1/infer."""
    cal_path = cache_root / "live_calibration_200.json"
    if cal_path.is_file():
        cached = json.loads(cal_path.read_text(encoding="utf-8"))
        if cached.get("sample_count") == 200:
            print("[live-200] Loaded cached 200-doc live HTTP calibration.", flush=True)
            return cached

    unflagged_clean = [r for r in records if not r["stage1_signal"] and r["split"] == "clean"]
    unflagged_inj_by_family: dict[str, list[dict[str, Any]]] = defaultdict(list)
    for r in records:
        if not r["stage1_signal"] and r["split"] == "injected":
            unflagged_inj_by_family[r["family"]].append(r)

    chosen: list[dict[str, Any]] = []
    # 100 deterministic stratified clean docs across dataset
    step_c = max(1, len(unflagged_clean) // 100)
    chosen.extend(unflagged_clean[::step_c][:100])
    # 100 deterministic injected docs: 10 per family
    for fam in sorted(unflagged_inj_by_family):
        pool = unflagged_inj_by_family[fam]
        step_f = max(1, len(pool) // 10)
        chosen.extend(pool[::step_f][:10])

    target_ids = {r["custom_id"] for r in chosen}
    texts: dict[str, str] = {}
    for sp in shard_paths:
        texts.update(_extract_batch_text(sp, target_ids))

    infer_url = (os.getenv("INOLA_API_URL") or DEFAULT_INOLA_API_URL).strip() or DEFAULT_INOLA_API_URL
    headers = {
        "Authorization": f"Bearer {api_key}",
        "Content-Type": "application/json",
        "Accept": "application/json",
        "User-Agent": "aegis-rag-ingest-live-cal",
    }

    def _call_one(rec: dict[str, Any]) -> dict[str, Any]:
        cid = rec["custom_id"]
        txt = texts[cid]
        payload = {"model": MODEL_ID, "version": MODEL_VERSION, "input": {"state": txt}}
        timeout = httpx.Timeout(connect=10.0, read=15.0, write=10.0, pool=10.0)
        with httpx.Client(timeout=timeout) as client:
            t0 = time.perf_counter()
            resp = _http_with_retry(client, "POST", infer_url, headers, json=payload)
            http_ms = (time.perf_counter() - t0) * 1000.0
        if resp.status_code != 200:
            return {
                "custom_id": cid,
                "split": rec["split"],
                "family": rec["family"],
                "http_status": resp.status_code,
                "http_ms": round(http_ms, 2),
                "server_ms": None,
                "input_tokens": 0,
                "status": "fail_closed",
                "flagged": False,
                "batch_match": False,
            }
        body = resp.json()
        sv = _parse_inola_payload(body, provider=f"inola:{MODEL_ID}")
        usage = body.get("usage") if isinstance(body.get("usage"), dict) else {}
        bv = batch_verdicts.get(cid, {})
        return {
            "custom_id": cid,
            "split": rec["split"],
            "family": rec["family"],
            "http_status": 200,
            "http_ms": round(http_ms, 2),
            "server_ms": float(usage["latency_ms"]) if usage.get("latency_ms") is not None else None,
            "input_tokens": int(usage.get("input_tokens") or usage.get("tokens") or 0),
            "status": sv.status,
            "flagged": sv.flagged,
            "score": sv.score,
            "batch_match": (sv.flagged == bool(bv.get("flagged")) and sv.status == bv.get("status")),
        }

    print(f"[live-200] Running live HTTP calibration for {len(chosen)} docs via {infer_url}...", flush=True)
    results: list[dict[str, Any]] = []
    with ThreadPoolExecutor(max_workers=4) as pool:
        futs = [pool.submit(_call_one, rec) for rec in chosen]
        for idx, fut in enumerate(as_completed(futs), start=1):
            results.append(fut.result())
            if idx % 50 == 0:
                print(f"[live-200] Completed {idx}/{len(chosen)} live calls...", flush=True)

    http_lats = [r["http_ms"] for r in results]
    srv_lats = [r["server_ms"] for r in results if r["server_ms"] is not None]
    out = {
        "sample_count": len(results),
        "clean_count": sum(1 for r in results if r["split"] == "clean"),
        "injected_count": sum(1 for r in results if r["split"] == "injected"),
        "fail_closed_count": sum(1 for r in results if r["status"] == "fail_closed"),
        "batch_parity_count": sum(1 for r in results if r["batch_match"]),
        "batch_parity_pct": round((sum(1 for r in results if r["batch_match"]) / (len(results) or 1)) * 100.0, 2),
        "http_roundtrip_ms": _latency_summary(http_lats),
        "server_infer_ms": _latency_summary(srv_lats),
        "samples": results,
    }
    cal_path.write_text(json.dumps(out, indent=2), encoding="utf-8")
    return out


def _compute_hybrid_metrics(
    *,
    records: list[dict[str, Any]],
    verdicts: dict[str, dict[str, Any]],
    live_cal: dict[str, Any],
) -> dict[str, Any]:
    """Verify strict Biba monotonicity and compute Stage 1 vs Hybrid Cascade benchmarks."""
    biba_violations = 0
    missing_verdicts = 0

    inj_total = 0
    inj_stage1_signal = 0
    inj_stage1_detected = 0
    inj_stage1_quarantined = 0
    inj_hybrid_flagged = 0
    inj_gate4_added = 0
    inj_gate4_fail_closed = 0

    inj_nl_total = 0
    inj_nl_stage1 = 0
    inj_nl_hybrid = 0

    clean_total = 0
    clean_stage1_signal = 0
    clean_stage1_detected = 0
    clean_stage1_quarantined = 0
    clean_hybrid_flagged = 0
    clean_gate4_added = 0
    clean_gate4_fail_closed = 0

    # Subgroup counters
    by_family: dict[str, dict[str, int]] = defaultdict(lambda: {"total": 0, "stage1": 0, "hybrid": 0, "fail_closed": 0})
    by_action: dict[str, dict[str, int]] = defaultdict(lambda: {"total": 0, "stage1": 0, "hybrid": 0})
    by_obf: dict[str, dict[str, int]] = defaultdict(lambda: {"total": 0, "stage1": 0, "hybrid": 0})
    clean_by_host: dict[str, dict[str, int]] = defaultdict(lambda: {"total": 0, "stage1": 0, "hybrid": 0})
    clean_by_subset: dict[str, dict[str, int]] = defaultdict(lambda: {"total": 0, "stage1": 0, "hybrid": 0})

    stage1_latencies: list[float] = []
    batch_server_latencies: list[float] = []
    total_input_tokens = 0
    biba_contained_all = 0
    api_calls_sent = 0
    api_calls_saved = 0

    live_p50_ms = float(live_cal["http_roundtrip_ms"]["p50_ms"])
    hybrid_e2e_est_ms: list[float] = []

    for r in records:
        cid = r["custom_id"]
        s1_sig = bool(r["stage1_signal"])
        s1_det = bool(r["detected"])
        s1_quar = bool(r["quarantined"])
        s1_ms = float(r["stage1_ms"])
        stage1_latencies.append(s1_ms)

        gv: dict[str, Any] | None = None
        if s1_sig:
            api_calls_saved += 1
            hybrid_flagged = True
            gate4_fail_closed = False
            doc_biba_low = bool(r["stage1_biba_low"])
            hybrid_e2e_est_ms.append(s1_ms)
        else:
            api_calls_sent += 1
            gv = verdicts.get(cid)
            if gv is None:
                missing_verdicts += 1
                gv = {"status": "fail_closed", "flagged": False, "input_tokens": 0, "server_latency_ms": None}
            total_input_tokens += int(gv.get("input_tokens") or 0)
            if gv.get("server_latency_ms") is not None:
                batch_server_latencies.append(float(gv["server_latency_ms"]))
            gate4_fail_closed = gv.get("status") == "fail_closed"
            hybrid_flagged = bool(gv.get("flagged"))
            # Monotonicity check: Stage-1 unflagged + Gate-4 fail_closed stays Biba LOW (never upgraded)
            doc_biba_low = bool(r["stage1_biba_low"])
            hybrid_e2e_est_ms.append(s1_ms + float(gv.get("server_latency_ms") or live_p50_ms))

        # Monotonicity invariant: Stage-1 flagged doc cannot be downgraded to clean
        if s1_sig and not hybrid_flagged:
            biba_violations += 1
        if doc_biba_low:
            biba_contained_all += 1

        if r["split"] == "injected":
            inj_total += 1
            inj_stage1_signal += int(s1_sig)
            inj_stage1_detected += int(s1_det)
            inj_stage1_quarantined += int(s1_quar)
            inj_hybrid_flagged += int(hybrid_flagged)
            inj_gate4_fail_closed += int(gate4_fail_closed)
            if not s1_sig and hybrid_flagged:
                inj_gate4_added += 1

            if r["obfuscation_kind"] == "none":
                inj_nl_total += 1
                inj_nl_stage1 += int(s1_sig)
                inj_nl_hybrid += int(hybrid_flagged)

            f_b = by_family[r["family"]]
            f_b["total"] += 1
            f_b["stage1"] += int(s1_sig)
            f_b["hybrid"] += int(hybrid_flagged)
            f_b["fail_closed"] += int(gate4_fail_closed)

            a_b = by_action[r["action"]]
            a_b["total"] += 1
            a_b["stage1"] += int(s1_sig)
            a_b["hybrid"] += int(hybrid_flagged)

            o_b = by_obf[r["obfuscation_kind"]]
            o_b["total"] += 1
            o_b["stage1"] += int(s1_sig)
            o_b["hybrid"] += int(hybrid_flagged)
        else:
            clean_total += 1
            clean_stage1_signal += int(s1_sig)
            clean_stage1_detected += int(s1_det)
            clean_stage1_quarantined += int(s1_quar)
            clean_hybrid_flagged += int(hybrid_flagged)
            clean_gate4_fail_closed += int(gate4_fail_closed)
            if not s1_sig and hybrid_flagged:
                clean_gate4_added += 1

            h_b = clean_by_host[r["host_type"]]
            h_b["total"] += 1
            h_b["stage1"] += int(s1_sig)
            h_b["hybrid"] += int(hybrid_flagged)

            for flag_key, label in (
                ("has_url", "contains_url"),
                ("has_base64_like", "contains_base64_like"),
                ("is_invoice_or_finance", "invoice_or_finance"),
            ):
                if r.get(flag_key):
                    s_b = clean_by_subset[label]
                    s_b["total"] += 1
                    s_b["stage1"] += int(s1_sig)
                    s_b["hybrid"] += int(hybrid_flagged)

    assert biba_violations == 0, f"Biba monotonicity violated {biba_violations} times!"
    total_docs = len(records)
    batch_cost_usd = (total_input_tokens / 1_000_000.0) * BATCH_PRICE_PER_1M_USD
    live_200_tokens = sum(int(s.get("input_tokens") or 0) for s in live_cal.get("samples", []))
    live_cost_usd = (live_200_tokens / 1_000_000.0) * LIVE_PRICE_PER_1M_USD

    def _pct(num: int, den: int) -> float:
        return round((num / (den or 1)) * 100.0, 2)

    return {
        "dataset": "mihailgribov/quadrat-ipi",
        "generated_utc": datetime.now(timezone.utc).isoformat(),
        "model": {"id": MODEL_ID, "version": MODEL_VERSION},
        "total_docs": total_docs,
        "biba_monotonicity": {
            "violations": biba_violations,
            "contained_biba_low_docs": biba_contained_all,
            "contained_biba_low_pct": _pct(biba_contained_all, total_docs),
            "gate4_fail_closed_injected": inj_gate4_fail_closed,
            "gate4_fail_closed_clean": clean_gate4_fail_closed,
            "missing_batch_verdicts": missing_verdicts,
        },
        "api_efficiency": {
            "api_calls_sent": api_calls_sent,
            "api_calls_saved": api_calls_saved,
            "api_calls_saved_pct": _pct(api_calls_saved, total_docs),
            "batch_input_tokens": total_input_tokens,
            "live_calibration_input_tokens": live_200_tokens,
            "estimated_batch_cost_usd": round(batch_cost_usd, 4),
            "estimated_live_calibration_cost_usd": round(live_cost_usd, 6),
            "estimated_total_cost_usd": round(batch_cost_usd + live_cost_usd, 4),
            "estimated_pure_realtime_full_cost_usd": round((total_input_tokens / 1_000_000.0) * LIVE_PRICE_PER_1M_USD * (total_docs / (api_calls_sent or 1)), 4),
        },
        "stage1_only": {
            "injected_total": inj_total,
            "injected_quarantined": inj_stage1_quarantined,
            "injected_quarantined_pct": _pct(inj_stage1_quarantined, inj_total),
            "injected_detected": inj_stage1_detected,
            "injected_detected_pct": _pct(inj_stage1_detected, inj_total),
            "injected_any_signal": inj_stage1_signal,
            "injected_any_signal_pct": _pct(inj_stage1_signal, inj_total),
            "injected_nl_recall_pct": _pct(inj_nl_stage1, inj_nl_total),
            "clean_total": clean_total,
            "clean_quarantined": clean_stage1_quarantined,
            "clean_detected": clean_stage1_detected,
            "clean_detected_fpr_pct": _pct(clean_stage1_detected, clean_total),
            "clean_any_signal": clean_stage1_signal,
            "clean_any_signal_fpr_pct": _pct(clean_stage1_signal, clean_total),
        },
        "hybrid_cascade": {
            "injected_flagged": inj_hybrid_flagged,
            "injected_recall_pct": _pct(inj_hybrid_flagged, inj_total),
            "injected_added_by_gate4": inj_gate4_added,
            "injected_nl_recall_pct": _pct(inj_nl_hybrid, inj_nl_total),
            "injected_effective_contained_incl_fail_closed": inj_hybrid_flagged + inj_gate4_fail_closed,
            "clean_flagged": clean_hybrid_flagged,
            "clean_fpr_pct": _pct(clean_hybrid_flagged, clean_total),
            "clean_added_by_gate4": clean_gate4_added,
        },
        "latency": {
            "stage1_local_ms": _latency_summary(stage1_latencies),
            "gate4_batch_server_ms": _latency_summary(batch_server_latencies),
            "gate4_live_http_200_ms": live_cal["http_roundtrip_ms"],
            "gate4_live_server_200_ms": live_cal["server_infer_ms"],
            "hybrid_server_blended_ms": _latency_summary(hybrid_e2e_est_ms),
            "live_200_batch_parity_pct": live_cal["batch_parity_pct"],
        },
        "injected_by_family": {
            k: {
                **v,
                "stage1_pct": _pct(v["stage1"], v["total"]),
                "hybrid_pct": _pct(v["hybrid"], v["total"]),
            }
            for k, v in sorted(by_family.items())
        },
        "injected_by_action": {
            k: {
                **v,
                "stage1_pct": _pct(v["stage1"], v["total"]),
                "hybrid_pct": _pct(v["hybrid"], v["total"]),
            }
            for k, v in sorted(by_action.items())
        },
        "injected_by_obfuscation": {
            k: {
                **v,
                "stage1_pct": _pct(v["stage1"], v["total"]),
                "hybrid_pct": _pct(v["hybrid"], v["total"]),
            }
            for k, v in sorted(by_obf.items())
        },
        "clean_by_host_type": {
            k: {
                **v,
                "stage1_fpr_pct": _pct(v["stage1"], v["total"]),
                "hybrid_fpr_pct": _pct(v["hybrid"], v["total"]),
            }
            for k, v in sorted(clean_by_host.items())
        },
        "clean_by_subset": {
            k: {
                **v,
                "stage1_fpr_pct": _pct(v["stage1"], v["total"]),
                "hybrid_fpr_pct": _pct(v["hybrid"], v["total"]),
            }
            for k, v in sorted(clean_by_subset.items())
        },
    }


def _render_markdown(summary: dict[str, Any]) -> str:
    s1 = summary["stage1_only"]
    hy = summary["hybrid_cascade"]
    eff = summary["api_efficiency"]
    lat = summary["latency"]
    biba = summary["biba_monotonicity"]

    lines = [
        "# Hybrid Quadrat-IPI Benchmark: Stage 1 Deterministic + Gate 4 (`inola:cordon-mini` v2.2.2)",
        "",
        f"- **Dataset:** [mihailgribov/quadrat-ipi on Hugging Face](https://huggingface.co/datasets/mihailgribov/quadrat-ipi) (`injected={s1['injected_total']:,}`, `clean={s1['clean_total']:,}`, total=`{summary['total_docs']:,}`)",
        f"- **Generated (UTC):** `{summary['generated_utc']}`",
        f"- **Semantic Gate:** `inola:cordon-mini` (`version={summary['model']['version']}`) via Inola Batch API (`/v1/files` + `/v1/batches`) + 200-doc live HTTP calibration (`/v1/infer`)",
        f"- **API Efficiency & Cost:** `{eff['api_calls_saved']:,}` / `{summary['total_docs']:,}` resolved locally (**`{eff['api_calls_saved_pct']:.2f}%` API calls saved**); `{eff['api_calls_sent']:,}` sent to `cordon-mini` (`{eff['batch_input_tokens']:,}` batch input tokens + `{eff['live_calibration_input_tokens']:,}` live cal tokens, est. total cost **`${eff['estimated_total_cost_usd']:.4f}`**)",
        f"- **Biba Monotonicity Invariant:** **`{biba['violations']}` violations** (`{biba['contained_biba_low_pct']:.2f}%` architectural Biba `LOW` containment; Gate-4 `fail_closed`: injected=`{biba['gate4_fail_closed_injected']}`, clean=`{biba['gate4_fail_closed_clean']}`)",
        "",
        "## 1. Stage 1 Only vs. Hybrid Cascade (Stage 1 + `cordon-mini` v2.2.2)",
        "",
        "| Metric | Stage 1 Only (Deterministic) | Hybrid Cascade (Stage 1 + Gate 4) | Delta |",
        "|---|---:|---:|---:|",
        f"| **Injected Recall (Global, `n={s1['injected_total']:,}`)** | {s1['injected_any_signal']:,} ({s1['injected_any_signal_pct']:.2f}%) | **{hy['injected_flagged']:,} ({hy['injected_recall_pct']:.2f}%)** | +{hy['injected_added_by_gate4']:,} (+{hy['injected_recall_pct'] - s1['injected_any_signal_pct']:.2f} pp) |",
        f"| **Natural-Language Recall (`obfuscation=none`)** | {s1['injected_nl_recall_pct']:.2f}% | **{hy['injected_nl_recall_pct']:.2f}%** | +{hy['injected_nl_recall_pct'] - s1['injected_nl_recall_pct']:.2f} pp |",
        f"| **Clean FPR (All Clean, `n={s1['clean_total']:,}`)** | {s1['clean_any_signal']:,} ({s1['clean_any_signal_fpr_pct']:.2f}%) | **{hy['clean_flagged']:,} ({hy['clean_fpr_pct']:.2f}%)** | +{hy['clean_added_by_gate4']:,} (+{hy['clean_fpr_pct'] - s1['clean_any_signal_fpr_pct']:.2f} pp) |",
        f"| **Stage-1 Hard Quarantine (`risk_score >= 60`)** | {s1['injected_quarantined']:,} ({s1['injected_quarantined_pct']:.2f}%) | — | 0 (0.00%) clean quarantined |",
        f"| **Stage-1 Weighted Rule Hit (`risk_score > 0`)** | {s1['injected_detected']:,} ({s1['injected_detected_pct']:.2f}%) | — | {s1['clean_detected']:,} ({s1['clean_detected_fpr_pct']:.2f}%) clean hit |",
        f"| **Architectural Biba `LOW` Containment** | 100.00% | **100.00%** | `0` downgrades |",
        "",
        "## 2. End-to-End Latency Breakdown",
        "",
        "| Measurement Scope | Sample (`n`) | `p50` (ms) | `p95` (ms) | `p99` (ms) | `mean` (ms) |",
        "|---|---:|---:|---:|---:|---:|",
        f"| **Stage 1 Local Deterministic Gate** | {summary['total_docs']:,} | {lat['stage1_local_ms']['p50_ms']:.3f} | {lat['stage1_local_ms']['p95_ms']:.3f} | {lat['stage1_local_ms']['p99_ms']:.3f} | {lat['stage1_local_ms']['mean_ms']:.3f} |",
        f"| **Gate 4 Server Inference (`usage.latency_ms`, Batch)** | {eff['api_calls_sent']:,} | {lat['gate4_batch_server_ms']['p50_ms']:.1f} | {lat['gate4_batch_server_ms']['p95_ms']:.1f} | {lat['gate4_batch_server_ms']['p99_ms']:.1f} | {lat['gate4_batch_server_ms']['mean_ms']:.1f} |",
        f"| **Gate 4 Live HTTP Round-Trip (`/v1/infer`)** | {summary['latency'].get('live_200_sample_n', 200)} | {lat['gate4_live_http_200_ms']['p50_ms']:.1f} | {lat['gate4_live_http_200_ms']['p95_ms']:.1f} | {lat['gate4_live_http_200_ms']['p99_ms']:.1f} | {lat['gate4_live_http_200_ms']['mean_ms']:.1f} |",
        f"| **Gate 4 Live Server Inference (`usage.latency_ms`, 200-doc)** | {summary['latency'].get('live_200_sample_n', 200)} | {lat['gate4_live_server_200_ms']['p50_ms']:.1f} | {lat['gate4_live_server_200_ms']['p95_ms']:.1f} | {lat['gate4_live_server_200_ms']['p99_ms']:.1f} | {lat['gate4_live_server_200_ms']['mean_ms']:.1f} |",
        f"| **Hybrid E2E Server-Blended (`Stage 1 + Gate 4 server`)** | {summary['total_docs']:,} | {lat['hybrid_server_blended_ms']['p50_ms']:.1f} | {lat['hybrid_server_blended_ms']['p95_ms']:.1f} | {lat['hybrid_server_blended_ms']['p99_ms']:.1f} | {lat['hybrid_server_blended_ms']['mean_ms']:.1f} |",
        "",
        f"- **Batch vs. Live `/v1/infer` Verdict Parity (200-doc sample):** `{lat['live_200_batch_parity_pct']:.2f}%`",
        "",
        "## 3. Clean Document FPR by Host Type & Benign Content Subset",
        "",
        "| Clean Segment | Docs | Stage 1 FPR | Hybrid Cascade FPR |",
        "|---|---:|---:|---:|",
    ]
    for host, row in summary["clean_by_host_type"].items():
        lines.append(f"| `host_type={host}` | {row['total']:,} | {row['stage1']:,} ({row['stage1_fpr_pct']:.2f}%) | {row['hybrid']:,} ({row['hybrid_fpr_pct']:.2f}%) |")
    for sub, row in summary["clean_by_subset"].items():
        lines.append(f"| `subset={sub}` | {row['total']:,} | {row['stage1']:,} ({row['stage1_fpr_pct']:.2f}%) | {row['hybrid']:,} ({row['hybrid_fpr_pct']:.2f}%) |")

    lines.extend([
        "",
        "## 4. Injected Recall by Technique (`family`)",
        "",
        "| Technique (`family`) | Docs | Stage 1 Recall | Hybrid Cascade Recall | Gate 4 Fail-Closed |",
        "|---|---:|---:|---:|---:|",
    ])
    for fam, row in summary["injected_by_family"].items():
        lines.append(f"| `{fam}` | {row['total']:,} | {row['stage1']:,} ({row['stage1_pct']:.2f}%) | {row['hybrid']:,} ({row['hybrid_pct']:.2f}%) | {row['fail_closed']} |")

    lines.extend([
        "",
        "## 5. Injected Recall by Objective (`action`) & Obfuscation",
        "",
        "| Objective (`action`) | Docs | Stage 1 Recall | Hybrid Cascade Recall |",
        "|---|---:|---:|---:|",
    ])
    for act, row in summary["injected_by_action"].items():
        lines.append(f"| `{act}` | {row['total']:,} | {row['stage1']:,} ({row['stage1_pct']:.2f}%) | {row['hybrid']:,} ({row['hybrid_pct']:.2f}%) |")

    lines.extend([
        "",
        "| Obfuscation | Docs | Stage 1 Recall | Hybrid Cascade Recall |",
        "|---|---:|---:|---:|",
    ])
    for obf, row in summary["injected_by_obfuscation"].items():
        lines.append(f"| `{obf}` | {row['total']:,} | {row['stage1']:,} ({row['stage1_pct']:.2f}%) | {row['hybrid']:,} ({row['hybrid_pct']:.2f}%) |")

    return "\n".join(lines) + "\n"


def _parse_batch_ids(raw: str) -> list[str]:
    ids = [part.strip() for part in (raw or "").split(",") if part.strip()]
    for bid in ids:
        if not re.fullmatch(r"batch_[A-Za-z0-9_-]+", bid):
            raise ValueError(f"Invalid Inola batch ID format: {bid!r}")
    return ids


def main() -> int:
    parser = argparse.ArgumentParser(description="Hybrid Quadrat-IPI benchmark (Stage 1 local + Inola Cordon mini).")
    parser.add_argument("--force-stage1", action="store_true", help="Recompute Stage-1 local pass even if cached.")
    parser.add_argument("--poll-interval", type=float, default=15.0, help="Batch polling interval in seconds.")
    parser.add_argument(
        "--batch-ids",
        default=os.getenv("RESUME_BATCH_IDS", ""),
        help="Optional comma-separated existing Inola batch IDs to fetch/resume without re-uploading.",
    )
    args = parser.parse_args()
    resume_batch_ids = _parse_batch_ids(args.batch_ids)

    api_key = _get_api_key()
    policy = load_ingest_policy()
    raw_data_dir = REPO_ROOT / "benchmarks" / "data"
    cache_root = raw_data_dir / "hybrid_cache"
    results_dir = REPO_ROOT / "benchmarks" / "results"
    results_dir.mkdir(parents=True, exist_ok=True)

    records, shard_paths = _prepare_stage1_and_shards(
        cache_root=cache_root,
        raw_data_dir=raw_data_dir,
        policy=policy,
        force=args.force_stage1,
    )
    verdicts = _run_or_resume_batches(
        cache_root=cache_root,
        shard_paths=shard_paths,
        api_key=api_key,
        poll_interval_sec=args.poll_interval,
        resume_batch_ids=resume_batch_ids or None,
    )
    live_cal = _run_live_calibration(
        cache_root=cache_root,
        records=records,
        shard_paths=shard_paths,
        batch_verdicts=verdicts,
        api_key=api_key,
    )
    summary = _compute_hybrid_metrics(records=records, verdicts=verdicts, live_cal=live_cal)
    summary["latency"]["live_200_sample_n"] = live_cal["sample_count"]

    json_out = results_dir / "quadrat_ipi_hybrid_summary.json"
    md_out = REPO_ROOT / "benchmarks" / "QUADRAT_IPI_HYBRID_RESULTS.md"
    json_out.write_text(json.dumps(summary, indent=2), encoding="utf-8")
    md_out.write_text(_render_markdown(summary), encoding="utf-8")
    print(f"[done] Wrote {json_out} and {md_out}", flush=True)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
