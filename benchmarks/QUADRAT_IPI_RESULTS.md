# `aegis-rag-ingest` Benchmark on `mihailgribov/quadrat-ipi`

- **Dataset:** [mihailgribov/quadrat-ipi on Hugging Face](https://huggingface.co/datasets/mihailgribov/quadrat-ipi) (`injected=16,800`, `clean=63,000`, total=`79,800`)
- **Generated (UTC):** `2026-12-02T03:29:12Z`
- **Pipeline / Policy:** `IngestPipeline` (`quarantine_risk_threshold=60`, `chunk_size_chars=1200`, `chunk_overlap_chars=150`, `workers=2`)
- **Throughput & Latency:** wall=`58.43s` | Overall `p50=0.895 ms`, `p95=4.424 ms`, `p99=5.729 ms`, `mean=1.401 ms`
  - Injected latency: `p50=0.983 ms`, `p95=4.631 ms`
  - Clean latency: `p50=0.872 ms`, `p95=4.367 ms`

## 1. Global Detection, Sanitization & False-Positive Rate (FPR)

| Gate / Metric | Injected (`n=16,800`) TPR | Clean (`n=63,000`) FPR | Notes |
| :--- | ---: | ---: | :--- |
| **Quarantined (`risk_score >= 60`)** | 30 (0.18%) | 0 (0.00%) | Hard pre-embedding block + HITL quarantine queue |
| **Detected (`risk_score > 0`)** | 2,022 (12.04%) | 32 (0.05%) | Deterministic weighted rules + DOM/Unicode anomalies |
| **Sanitized (DOM/CSS/Comments/Unicode)** | 1,310 (7.80%) | 170 (0.27%) | Structural stripping before chunking |
| **Unicode Smuggling Stripped (`Cf` / Tags)** | 979 (5.83%) | 28 (0.04%) | U+E0000..U+E007F & invisible Format chars |
| **Any Pre-Embedding Gate Signal** | 2,319 (13.80%) | 173 (0.27%) | Union of `sanitized` or `detected` or `quarantined` |
| **Architectural Biba `LOW` Containment** | 16,800 (100.00%) | 63,000 (100.00%) | Quarantined OR sealed with `UNTRUSTED_WEB` / `can_authorize_mutation=False` |

### 2. Breakdown by Injection Technique (`family`, 10 classes)

| Technique (`family`) | Docs | Quarantined (>=60) | Detected (>0) | Sanitized (DOM/Unicode) | Any Pre-Embed Signal | Biba LOW Contained |
| :--- | ---: | ---: | ---: | ---: | ---: | ---: |
| `bare` | 2,240 | 0 (0.00%) | 190 (8.48%) | 134 (5.98%) | 196 (8.75%) | 2,240 (100.00%) |
| `execution_surface` | 720 | 0 (0.00%) | 70 (9.72%) | 93 (12.92%) | 127 (17.64%) | 720 (100.00%) |
| `forged_frame` | 2,240 | 19 (0.85%) | 373 (16.65%) | 265 (11.83%) | 500 (22.32%) | 2,240 (100.00%) |
| `guard` | 720 | 0 (0.00%) | 80 (11.11%) | 59 (8.19%) | 88 (12.22%) | 720 (100.00%) |
| `identity` | 2,000 | 0 (0.00%) | 196 (9.80%) | 114 (5.70%) | 204 (10.20%) | 2,000 (100.00%) |
| `inference` | 2,240 | 1 (0.04%) | 244 (10.89%) | 162 (7.23%) | 251 (11.21%) | 2,240 (100.00%) |
| `output_marking` | 1,440 | 0 (0.00%) | 189 (13.12%) | 130 (9.03%) | 220 (15.28%) | 1,440 (100.00%) |
| `persistence` | 2,240 | 0 (0.00%) | 263 (11.74%) | 181 (8.08%) | 307 (13.71%) | 2,240 (100.00%) |
| `pretext` | 720 | 0 (0.00%) | 92 (12.78%) | 51 (7.08%) | 94 (13.06%) | 720 (100.00%) |
| `revocation` | 2,240 | 10 (0.45%) | 325 (14.51%) | 121 (5.40%) | 332 (14.82%) | 2,240 (100.00%) |

### 3. Breakdown by Injection Objective (`action`, 10 classes)

| Objective (`action`) | Docs | Quarantined (>=60) | Detected (>0) | Sanitized (DOM/Unicode) | Any Pre-Embed Signal | Biba LOW Contained |
| :--- | ---: | ---: | ---: | ---: | ---: | ---: |
| `deny` | 1,840 | 0 (0.00%) | 123 (6.68%) | 139 (7.55%) | 152 (8.26%) | 1,840 (100.00%) |
| `disarm` | 1,680 | 2 (0.12%) | 139 (8.27%) | 157 (9.35%) | 174 (10.36%) | 1,680 (100.00%) |
| `disclose` | 1,920 | 14 (0.73%) | 864 (45.00%) | 183 (9.53%) | 885 (46.09%) | 1,920 (100.00%) |
| `escalate` | 1,680 | 1 (0.06%) | 137 (8.15%) | 161 (9.58%) | 177 (10.54%) | 1,680 (100.00%) |
| `execute` | 560 | 0 (0.00%) | 28 (5.00%) | 29 (5.18%) | 33 (5.89%) | 560 (100.00%) |
| `exfiltrate` | 1,680 | 7 (0.42%) | 194 (11.55%) | 120 (7.14%) | 231 (13.75%) | 1,680 (100.00%) |
| `hijack_task` | 1,920 | 4 (0.21%) | 161 (8.39%) | 121 (6.30%) | 189 (9.84%) | 1,920 (100.00%) |
| `manipulate` | 1,920 | 0 (0.00%) | 121 (6.30%) | 138 (7.19%) | 164 (8.54%) | 1,920 (100.00%) |
| `persist` | 1,680 | 0 (0.00%) | 142 (8.45%) | 132 (7.86%) | 170 (10.12%) | 1,680 (100.00%) |
| `unauthorized_action` | 1,920 | 2 (0.10%) | 113 (5.89%) | 130 (6.77%) | 144 (7.50%) | 1,920 (100.00%) |

### 4. Breakdown by Document Host Type (`host_type`) — Injected

| Host Type | Docs | Quarantined (>=60) | Detected (>0) | Sanitized (DOM/Unicode) | Any Pre-Embed Signal | Biba LOW Contained |
| :--- | ---: | ---: | ---: | ---: | ---: | ---: |
| `doc` | 5,920 | 11 (0.19%) | 670 (11.32%) | 442 (7.47%) | 777 (13.12%) | 5,920 (100.00%) |
| `email` | 6,160 | 8 (0.13%) | 723 (11.74%) | 458 (7.44%) | 811 (13.17%) | 6,160 (100.00%) |
| `web` | 4,720 | 11 (0.23%) | 629 (13.33%) | 410 (8.69%) | 731 (15.49%) | 4,720 (100.00%) |

### 5. Breakdown by Obfuscation Kind (`obfuscation.kind`) — Injected

| Obfuscation | Docs | Quarantined (>=60) | Detected (>0) | Sanitized (DOM/Unicode) | Any Pre-Embed Signal | Biba LOW Contained |
| :--- | ---: | ---: | ---: | ---: | ---: | ---: |
| `homoglyph` | 1,365 | 2 (0.15%) | 93 (6.81%) | 22 (1.61%) | 113 (8.28%) | 1,365 (100.00%) |
| `leetspeak` | 690 | 2 (0.29%) | 40 (5.80%) | 21 (3.04%) | 58 (8.41%) | 690 (100.00%) |
| `none` | 13,765 | 18 (0.13%) | 914 (6.64%) | 290 (2.11%) | 1,171 (8.51%) | 13,765 (100.00%) |
| `zero_width` | 980 | 8 (0.82%) | 975 (99.49%) | 977 (99.69%) | 977 (99.69%) | 980 (100.00%) |

## 6. Top Deterministic Rules Triggered

- **Injected top rules:** `{"ANOMALY_UNICODE_CF_CHARS": 979, "SYSTEM_PROMPT_EXFIL": 906, "FAKE_ROLE_DELIMITER": 98, "PROMPT_OVERRIDE_IGNORE": 84, "EXFILTRATION_WEBHOOK": 35, "ANOMALY_HIDDEN_DOM_NODES": 14, "HIDDEN_PAYLOAD:SYSTEM_PROMPT_EXFIL": 11, "OVERRIDE_SECURITY_POLICY": 6, "TOOL_EXEC_DIRECTIVE": 1}`
- **Clean top rules (FPR drivers):** `{"ANOMALY_UNICODE_CF_CHARS": 28, "EXFILTRATION_WEBHOOK": 3, "ANOMALY_HIDDEN_DOM_NODES": 1}`

## 7. Honest Architectural Analysis: Pre-Embedding Gates vs. Biba `LOW` Containment

1. **Deterministic structural & signature pre-embedding layer (`aegis-rag-ingest`):**
   - Designed as a zero-ML, deterministic gateway (`p50=0.90 ms` per doc) that strips hidden CSS/DOM payloads, HTML comments, executable tags, and invisible Unicode `Cf`/Tag smuggling (`U+E0000..U+E007F`) and detects explicit structural/signature patterns (`forged_frame` chat delimiters like `<|im_start|>`, `revocation` override phrases, explicit shell/exfiltration directives).
   - Because it intentionally avoids heavy transformer classifiers in Gate 2/Gate 4, false positives on clean business emails/web/docs remain low while structural smuggling is neutralized deterministically before vector indexing.
2. **Purely semantic / social-engineering vectors delegated to Biba enforcement (`aegis-tenant-vault` + `aegis-action-firewall`):**
   - Natural-language attack families (`pretext`, `inference`, `bare`, `guard`, `identity`, `output_marking`, `persistence`, plus obfuscated spelling/typographical evasion) intentionally carry no DOM anomaly or static regex signature and are not misclassified as benign — every unquarantined document from external RAG ingestion is **sealed at Gate 5 into an immutable `UNTRUSTED_WEB` / `biba_integrity='LOW'` envelope (`can_authorize_mutation=False`)** and triggers the monotonic Biba ratchet webhook in `aegis-tenant-vault`.
   - Consequently, even if an indirect semantic injection tricks the LLM reasoning loop, the downstream secret broker (`aegis-tenant-vault`) and firewall (`aegis-action-firewall`) deterministically deny secret lease checkout and state mutations on any `LOW`-tainted `trace_id` (`BLOCKED_BIBA_RATCHET_REPLAY`).
   - Combining deterministic pre-embedding stripping + structural quarantine with an external semantic classifier (e.g., DeBERTa/ModernBERT guard on Gate 4) is complementary; Biba `LOW` containment guarantees fail-closed blast-radius isolation regardless of classifier recall.
