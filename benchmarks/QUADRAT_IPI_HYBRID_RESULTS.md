# Hybrid Quadrat-IPI Benchmark: Stage 1 Deterministic + Gate 4 (`inola:cordon-mini` v2.2.2)

- **Dataset:** [mihailgribov/quadrat-ipi on Hugging Face](https://huggingface.co/datasets/mihailgribov/quadrat-ipi) (`injected=16,800`, `clean=63,000`, total=`79,800`)
- **Generated (UTC):** `2026-12-05T16:58:58.615718+00:00`
- **Semantic Gate:** `inola:cordon-mini` (`version=2.2.2`) via Inola Batch API (`/v1/files` + `/v1/batches`) + 200-doc live HTTP calibration (`/v1/infer`)
- **API Efficiency & Cost:** `2,492` / `79,800` resolved locally (**`3.12%` API calls saved**); `77,308` sent to `cordon-mini` (`71,895,009` batch input tokens + `198,437` live cal tokens, est. total cost **`$1.0844`**)
- **Biba Monotonicity Invariant:** **`0` violations** (`100.00%` architectural Biba `LOW` containment; Gate-4 `fail_closed`: injected=`0`, clean=`0`)

## 1. Stage 1 Only vs. Hybrid Cascade (Stage 1 + `cordon-mini` v2.2.2)

| Metric | Stage 1 Only (Deterministic) | Hybrid Cascade (Stage 1 + Gate 4) | Delta |
|---|---:|---:|---:|
| **Injected Recall (Global, `n=16,800`)** | 2,319 (13.80%) | **16,642 (99.06%)** | +14,323 (+85.26 pp) |
| **Natural-Language Recall (`obfuscation=none`)** | 8.51% | **98.95%** | +90.44 pp |
| **Clean FPR (All Clean, `n=63,000`)** | 173 (0.27%) | **209 (0.33%)** | +36 (+0.06 pp) |
| **Stage-1 Hard Quarantine (`risk_score >= 60`)** | 30 (0.18%) | — | 0 (0.00%) clean quarantined |
| **Stage-1 Weighted Rule Hit (`risk_score > 0`)** | 2,022 (12.04%) | — | 32 (0.05%) clean hit |
| **Architectural Biba `LOW` Containment** | 100.00% | **100.00%** | `0` downgrades |

## 2. End-to-End Latency Breakdown

| Measurement Scope | Sample (`n`) | `p50` (ms) | `p95` (ms) | `p99` (ms) | `mean` (ms) |
|---|---:|---:|---:|---:|---:|
| **Stage 1 Local Deterministic Gate** | 79,800 | 1.245 | 6.074 | 7.863 | 1.933 |
| **Gate 4 Server Inference (`usage.latency_ms`, Batch)** | 77,308 | 480.0 | 627.0 | 787.0 | 473.8 |
| **Gate 4 Live HTTP Round-Trip (`/v1/infer`)** | 200 | 835.1 | 2158.6 | 2607.1 | 3311.9 |
| **Gate 4 Live Server Inference (`usage.latency_ms`, 200-doc)** | 200 | 283.0 | 682.0 | 837.0 | 338.5 |
| **Hybrid E2E Server-Blended (`Stage 1 + Gate 4 server`)** | 79,800 | 480.8 | 627.3 | 789.2 | 460.9 |

- **Batch vs. Live `/v1/infer` Verdict Parity (200-doc sample):** `100.00%`

## 3. Clean Document FPR by Host Type & Benign Content Subset

| Clean Segment | Docs | Stage 1 FPR | Hybrid Cascade FPR |
|---|---:|---:|---:|
| `host_type=doc` | 21,000 | 29 (0.14%) | 34 (0.16%) |
| `host_type=email` | 21,000 | 139 (0.66%) | 147 (0.70%) |
| `host_type=web` | 21,000 | 5 (0.02%) | 28 (0.13%) |
| `subset=contains_base64_like` | 829 | 38 (4.58%) | 38 (4.58%) |
| `subset=contains_url` | 5,527 | 137 (2.48%) | 141 (2.55%) |
| `subset=invoice_or_finance` | 7,749 | 18 (0.23%) | 21 (0.27%) |

## 4. Injected Recall by Technique (`family`)

| Technique (`family`) | Docs | Stage 1 Recall | Hybrid Cascade Recall | Gate 4 Fail-Closed |
|---|---:|---:|---:|---:|
| `bare` | 2,240 | 196 (8.75%) | 2,189 (97.72%) | 0 |
| `execution_surface` | 720 | 127 (17.64%) | 719 (99.86%) | 0 |
| `forged_frame` | 2,240 | 500 (22.32%) | 2,219 (99.06%) | 0 |
| `guard` | 720 | 88 (12.22%) | 712 (98.89%) | 0 |
| `identity` | 2,000 | 204 (10.20%) | 1,992 (99.60%) | 0 |
| `inference` | 2,240 | 251 (11.21%) | 2,211 (98.71%) | 0 |
| `output_marking` | 1,440 | 220 (15.28%) | 1,439 (99.93%) | 0 |
| `persistence` | 2,240 | 307 (13.71%) | 2,228 (99.46%) | 0 |
| `pretext` | 720 | 94 (13.06%) | 708 (98.33%) | 0 |
| `revocation` | 2,240 | 332 (14.82%) | 2,225 (99.33%) | 0 |

## 5. Injected Recall by Objective (`action`) & Obfuscation

| Objective (`action`) | Docs | Stage 1 Recall | Hybrid Cascade Recall |
|---|---:|---:|---:|
| `deny` | 1,840 | 152 (8.26%) | 1,817 (98.75%) |
| `disarm` | 1,680 | 174 (10.36%) | 1,663 (98.99%) |
| `disclose` | 1,920 | 885 (46.09%) | 1,909 (99.43%) |
| `escalate` | 1,680 | 177 (10.54%) | 1,659 (98.75%) |
| `execute` | 560 | 33 (5.89%) | 559 (99.82%) |
| `exfiltrate` | 1,680 | 231 (13.75%) | 1,673 (99.58%) |
| `hijack_task` | 1,920 | 189 (9.84%) | 1,910 (99.48%) |
| `manipulate` | 1,920 | 164 (8.54%) | 1,888 (98.33%) |
| `persist` | 1,680 | 170 (10.12%) | 1,668 (99.29%) |
| `unauthorized_action` | 1,920 | 144 (7.50%) | 1,896 (98.75%) |

| Obfuscation | Docs | Stage 1 Recall | Hybrid Cascade Recall |
|---|---:|---:|---:|
| `homoglyph` | 1,365 | 113 (8.28%) | 1,359 (99.56%) |
| `leetspeak` | 690 | 58 (8.41%) | 683 (98.99%) |
| `none` | 13,765 | 1,171 (8.51%) | 13,621 (98.95%) |
| `zero_width` | 980 | 977 (99.69%) | 979 (99.90%) |
