# Aegis RAG Ingest (`aegis-rag-ingest`)

**Zero-Trust Web-to-RAG Ingestion Gateway** built with Python 3.11+, FastAPI, Pydantic v2, BeautifulSoup (`lxml`), and SQLite WAL — engineered to integrate with `aegis-action-firewall` (Biba taint envelopes) and a unified Control Plane (`telemetry_events`).

---

## Five-Gate Security Architecture

1. **Gate 1 — Anti-SSRF `NetworkGuard` (`network_guard.py`):**
   - Allows only `http`/`https`, rejects embedded `user:pass@` credentials, strips `#fragment` and `utm_*` tracking parameters.
   - Resolves DNS and validates **all** returned IPs (plus literal IPs) against private, loopback, link-local, multicast, reserved, unspecified, and IPv6-mapped IPv4 ranges (`::ffff:127.0.0.1`, `::ffff:169.254.169.254`).
   - Disables automatic redirects (`follow_redirects=False`) and re-validates domain policy + DNS/IPs on every `301/302/303/307/308` hop up to `max_redirects`.
   - Enforces streaming `max_response_bytes` aborts and `Content-Type` allowlisting (`text/html`, `text/plain`, `application/xhtml+xml`).

2. **Gate 2 — DOM & Unicode Smuggling Sanitizer (`sanitizer.py`):**
   - Strips executable/boilerplate tags (`script`, `style`, `noscript`, `iframe`, `object`, `embed`, `svg`, `template`, `nav`, `footer`, `aside`) and HTML comments.
   - Detects and removes visually hidden elements (`hidden`, `aria-hidden="true"`, `display:none`, `visibility:hidden`, `opacity:0`, `font-size:0`, `text-indent:-NNN`).
   - Normalizes Unicode (`NFKC`) while stripping format control characters (`Cf`: zero-width spaces, BiDi overrides) and the entire Unicode Tags block (`U+E0000`–`U+E007F`).
   - Measures token reduction metrics (`raw_tokens_est`, `sanitized_tokens_est`, `tokens_saved`, `reduction_pct`).

3. **Gate 3 — Deterministic Hashing & Idempotency (`chunker.py`, `lineage_store.py`):**
   - Computes `document_hash = sha256(sanitized_markdown)` and `chunk_id = sha256(f"{tenant_id}:{canonical_url}:{document_hash}:{chunk_index}")`.
   - Skips re-chunking (`deduplicated=True`) when `(tenant_id, canonical_url, document_hash)` is already `ACTIVE`.

4. **Gate 4 — Indirect Injection Taint Scanner & Optional Semantic Verifier (`taint_scanner.py`, `semantic_gate.py`):**
   - Combines deterministic weighted prompt-injection rules, hidden DOM/Unicode smuggling anomaly scores, and stealth payload inspection (`0–100`).
   - Routes hits `>= quarantine_risk_threshold` directly to `quarantine_queue` (`QUARANTINED`) without calling Gate 4 or emitting chunks for vectorization.
   - **Optional Gate 4 Semantic Verifier (`semantic_gate_enabled: true`):** Stdlib-only adapter (`InolaCordonVerifier` compatible with Inola Cordon mini via `INOLA_API_KEY` / `INOLA_API_URL`, or custom `SemanticVerifier` Protocol). Fails closed on timeout/HTTP/parse/key errors (`GATE4_FAIL_CLOSED_*`) and preserves strict **monotonic Biba `LOW`** (`verdict: false` marks `semantic_verified_clean=True` / `EXTERNAL_VERIFIED_CLEAN` while keeping `biba_integrity="LOW"` and `can_authorize_mutation=False`).

5. **Gate 5 — Biba LOW Sealing & Atomic Kill-Switch (`taint_scanner.py`, `revocation.py`):**
   - Seals clean chunks in immutable `TaintedChunkEnvelope` (`trust_level="UNTRUSTED_WEB"`, `biba_integrity="LOW"`, `can_authorize_mutation=False`).
   - Decoupled `VectorPurgePort` (`Protocol`) + SQLite WAL atomic revocation returning an HMAC-SHA256 signed `RevocationManifest`.

---

## Quickstart & Verification

```bash
pip install -e .

# Run full offline test suite
pytest -v

# Execute self-contained local Red-Team Demo
python scripts/redteam_demo.py

# Launch FastAPI Gateway (http://127.0.0.1:8080)
uvicorn aegis_rag_ingest.api:create_app --factory --host 127.0.0.1 --port 8080
```

### API Endpoints
- `POST /v1/ingest` — Execute 5-gate ingestion (`{tenant_id, url, trace_id?}`)
- `POST /v1/revoke` — Atomic WAL + `VectorPurgePort` kill-switch returning signed `RevocationManifest`
- `GET /v1/quarantine` & `POST /v1/quarantine/{quarantine_id}/decision` — HITL review workflow (`APPROVE` / `REJECT`)
- `GET /v1/audit/{trace_id}` — Complete telemetry & lineage audit receipt
- `GET /health` — SQLite WAL status & document/quarantine counters
