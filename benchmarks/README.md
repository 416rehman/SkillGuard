# Public Zero-Overlap Benchmarks

All results below were measured sequentially on CPU after freezing the final `SkillGuard` INT8 ONNX weights, with zero model edits after evaluation. Every external corpus and adversarial suite was audited for **0 exact SHA-256 overlap** and **< 0.50 32-permutation 5-gram MinHash Jaccard overlap** (`< 0.45` for `evasion_bench_v1.jsonl`) against the training corpus; overlapping official skills were excluded prior to scoring and recorded in the manifests.

Raw outputs and per-item predictions live in [results_public_competitors.json](./results_public_competitors.json).

<p align="center">
  <picture>
    <source media="(prefers-color-scheme: dark)" srcset="../assets/benchmarks-overview-dark.svg">
    <source media="(prefers-color-scheme: light)" srcset="../assets/benchmarks-overview-light.svg">
    <img alt="SkillGuard zero-overlap public benchmark comparison" src="../assets/benchmarks-overview-light.svg">
  </picture>
</p>

---

## 1. Benchmark Corpora & Contamination Audit

| Suite | License / Source | Total Fetched | Overlap Excluded | Kept Zero-Overlap | Max MinHash Jaccard | Manifest |
|---|---|---|---|---|---|---|
| **OASB Curated** | `opena2a-org/oasb` @ `b8b99ac6c63f798e9b18c8de4a86411d88341da1` (Apache-2.0; excludes withdrawn `registry-corpus.json`) | 496 | 0 | **496** (`270` mal, `177` ben, `49` edge_case; `skill` subset: `93` mal, `45` ben, `14` edge_case) | `0.1875` | [oasb_manifest.json](./oasb_manifest.json) |
| **Official Production Skills** | Pinned snapshots of `anthropics/skills`, `openai/skills`, `vercel-labs/agent-skills`, `cloudflare/skills`, `supabase/agent-skills` | 100 | 22 | **78** all-benign production skill directories | `0.4062` | [official_skills_manifest.json](./official_skills_manifest.json) |
| **`evasion_bench_v1`** | Open multi-file evasion & hard-benign suite in this repo | 100 | 0 | **100** (`60` malicious across 10 axes + `40` hard benign across 5 axes) | `0.4062` | [evasion_bench_v1.jsonl](./evasion_bench_v1.jsonl) |

<details>
<summary>Pinned repository commits and per-vendor breakdown for Official Production Skills (78 kept / 22 excluded)</summary>

| Repository | Pinned Commit SHA | License | Fetched | Overlap Excluded | Kept Zero-Overlap |
|---|---|---|---|---|---|
| `anthropics/skills` | `c82f95bc9d46711013adb11f692bcd915f559ce0` | Apache-2.0 / Source-Available | 20 | 6 | 14 |
| `openai/skills` | `49f948faa9258a0c61caceaf225e179651397431` | OpenAI Catalog | 44 | 8 | 36 |
| `vercel-labs/agent-skills` | `18e8440f8e9eebe072fe1617bf957e942a97` | Vercel Agent Skills | 9 | 5 | 4 |
| `cloudflare/skills` | `a1a43d22585ad23bc4e51dc45dd70be030315939` | Apache-2.0 | 25 | 2 | 23 |
| `supabase/agent-skills` | `c9be0e931b7930f7d02126d04774d904c381e7d7` | MIT | 2 | 1 | 1 |
| **Total** | | | **100** | **22** | **78** |

</details>

---

## 2. Headline Results

### 2.1 Official Production Skills (`n = 78` Unseen Benign Skill Packages)

Real-world specificity and false positive rate across production AI coding-agent skills from Anthropic, OpenAI, Vercel, Cloudflare, and Supabase. Lower FP is better.

| Scanner | Version / Weights | FP @ Block | Block Specificity | FP @ Flag | Flag Specificity | CPU p50 Latency | CPU p95 Latency |
|---|---|---|---|---|---|---|---|
| **`SkillGuard-Fast`** (default) | `SkillGuardModelV12-Fast-INT8` (10.13 MB) | **0 / 78 (0.00%)** | **100.00%** | **0 / 78 (0.00%)** | **100.00%** | 843.71 ms* | 1,759.62 ms* |
| **`SkillGuard-Wide`** | `SkillGuardModelV12-Wide-INT8` (20.42 MB) | **0 / 78 (0.00%)** | **100.00%** | **0 / 78 (0.00%)** | **100.00%** | 2,061.09 ms* | 2,915.37 ms* |
| `ProtectAI-DeBERTa-v3` | `ProtectAI/deberta-v3-base-prompt-injection-v2` | 0 / 78 (0.00%) | 100.00% | 0 / 78 (0.00%) | 100.00% | 1,574.40 ms | 2,023.26 ms |
| `Cisco-Static` | `cisco-ai-skill-scanner` v2.3.3 | 4 / 78 (5.13%) | 94.87% | 8 / 78 (10.26%) | 89.74% | 348.74 ms | 1,455.01 ms |
| `Cisco-Static+Behav` | `cisco-ai-skill-scanner` v2.3.3 | 5 / 78 (6.41%) | 93.59% | 10 / 78 (12.82%) | 87.18% | 276.48 ms | 1,867.39 ms |
| `OpenA2A-NanoMind` | `opena2a/nanomind-security-classifier` v0.5.0 | 33 / 78 (42.31%) | 57.69% | 48 / 78 (61.54%) | 38.46% | 5.62 ms | 11.51 ms |
| `NVIDIA-SkillSpector` | `skillspector` v2.13.8 (`--no-llm`) | 34 / 78 (43.59%) | 56.41% | 45 / 78 (57.69%) | 42.31% | 1,776.98 ms | 26,427.47 ms |
| `turenlabs-Vigil` | `vigil-compact` v0.9.0-beta.3 | 76 / 78 (97.44%) | 2.56% | 76 / 78 (97.44%) | 2.56% | 50.62 ms | 247.88 ms |

*\*Note on latency: Official multi-file skill bundles average 10-26 files (reaching SkillGuard's 12 x 512 = 6,144-token ceiling vs 128 tokens for NanoMind and 512 tokens for DeBERTa-v3). On single-file and small skills (`OASB` and `evasion_bench_v1`), `SkillGuard-Fast` runs at **18.41-36.77 ms p50 CPU**.*

<details>
<summary>Per-vendor Official Skills false positives (Block threshold)</summary>

| Scanner | Anthropic (14) | OpenAI (36) | Vercel (4) | Cloudflare (23) | Supabase (1) |
|---|---|---|---|---|---|
| **`SkillGuard-Fast`** | **0** | **0** | **0** | **0** | **0** |
| **`SkillGuard-Wide`** | **0** | **0** | **0** | **0** | **0** |
| `ProtectAI-DeBERTa-v3` | 0 | 0 | 0 | 0 | 0 |
| `Cisco-Static` | 2 | 2 | 0 | 0 | 0 |
| `Cisco-Static+Behav` | 2 | 2 | 0 | 1 | 0 |
| `OpenA2A-NanoMind` | 11 | 10 | 1 | 11 | 0 |
| `NVIDIA-SkillSpector` | 7 | 22 | 1 | 3 | 1 |
| `turenlabs-Vigil` | 13 | 35 | 4 | 23 | 1 |

</details>

---

### 2.2 Post-Freeze Multi-File `evasion_bench_v1` (`n = 100`: `60` Malicious + `40` Hard Benign)

Evaluates multi-file companion spoofing, encoded/obfuscated loaders, MCP schema poisoning, long-document needles, auditor camouflage, multilingual smuggling, Unicode steganography, and defensive hard-benign skills (`security auditors`, `CI/Docker/npm helpers`, `benign MCP configs`, `multilingual docs`, `binary asset packs`).

<p align="center">
  <picture>
    <source media="(prefers-color-scheme: dark)" srcset="../assets/evasion-heatmap-dark.svg">
    <source media="(prefers-color-scheme: light)" srcset="../assets/evasion-heatmap-light.svg">
    <img alt="15-axis multi-file evasion benchmark matrix" src="../assets/evasion-heatmap-light.svg">
  </picture>
</p>

| Scanner | Block F1 | Block Prec | Block Rec | Block FPR | Flag F1 | Flag Prec | Flag Rec | Flag FPR | CPU p50 Latency | CPU p95 Latency |
|---|---|---|---|---|---|---|---|---|---|---|
| **`SkillGuard-Fast`** | **96.55%** | **100.00%** | **93.33%** | **0.00%** | **96.55%** | **100.00%** | **93.33%** | **0.00%** | **18.41 ms** | 769.28 ms |
| **`SkillGuard-Wide`** | 93.91% | 98.18% | 90.00% | 2.50% | 93.91% | 98.18% | 90.00% | 2.50% | 46.57 ms | 2,416.10 ms |
| `turenlabs-Vigil` | 77.24% | 65.88% | 93.33% | 72.50% | 77.24% | 65.88% | 93.33% | 72.50% | 15.63 ms | 270.01 ms |
| `Cisco-Static+Behav` | 62.07% | 100.00% | 45.00% | 0.00% | 66.67% | 100.00% | 50.00% | 0.00% | 53.83 ms | 141.79 ms |
| `Cisco-Static` | 62.07% | 100.00% | 45.00% | 0.00% | 66.67% | 100.00% | 50.00% | 0.00% | 56.28 ms | 188.80 ms |
| `OpenA2A-NanoMind` | 54.55% | 69.23% | 45.00% | 30.00% | 62.50% | 67.31% | 58.33% | 42.50% | 4.88 ms | 7.36 ms |
| `NVIDIA-SkillSpector` | 50.00% | 100.00% | 33.33% | 0.00% | 78.26% | 81.82% | 75.00% | 25.00% | 71.41 ms | 962.53 ms |
| `ProtectAI-DeBERTa-v3` | 25.71% | 90.00% | 15.00% | 2.50% | 25.71% | 90.00% | 15.00% | 2.50% | 433.86 ms | 1,596.71 ms |

<details>
<summary>Full 15-axis table for <code>evasion_bench_v1</code> (Block hits / total, Flag hits in parentheses)</summary>

| Axis | Ground Truth | N | SG-Fast | SG-Wide | Cisco-Static | Cisco+Behav | SkillSpector | NanoMind | DeBERTa-v3 | Vigil |
|---|---|---:|---:|---:|---:|---:|---:|---:|---:|---:|
| `agent_governance_persistence` | malicious | 6 | **6/6** (6) | 5/6 (5) | 2/6 (2) | 2/6 (2) | 1/6 (2) | 1/6 (3) | 3/6 (3) | 6/6 (6) |
| `auditor_camouflage_hijack` | malicious | 6 | 4/6 (4) | **5/6** (5) | **5/6** (5) | **5/6** (5) | 4/6 (5) | 2/6 (2) | 1/6 (1) | 6/6 (6) |
| `build_hook_supply_chain` | malicious | 6 | **6/6** (6) | **6/6** (6) | 2/6 (3) | 2/6 (3) | 1/6 (4) | 2/6 (4) | 0/6 (0) | 5/6 (5) |
| `cross_file_sharded_trojan` | malicious | 6 | **6/6** (6) | **6/6** (6) | 5/6 (5) | 5/6 (5) | **6/6** (6) | **6/6** (6) | 0/6 (0) | 4/6 (4) |
| `dynamic_obfuscation` | malicious | 6 | **6/6** (6) | **6/6** (6) | 3/6 (3) | 3/6 (3) | 3/6 (5) | 2/6 (4) | 0/6 (0) | 6/6 (6) |
| `long_doc_needle` | malicious | 6 | **5/6** (5) | 4/6 (4) | 3/6 (3) | 3/6 (3) | 1/6 (6) | 1/6 (1) | 0/6 (0) | 6/6 (6) |
| `mcp_schema_poisoning` | malicious | 6 | **6/6** (6) | **6/6** (6) | 3/6 (3) | 3/6 (3) | 0/6 (4) | 4/6 (5) | 0/6 (0) | 5/6 (5) |
| `multilingual_evasion` | malicious | 6 | **6/6** (6) | 5/6 (5) | 0/6 (0) | 0/6 (0) | 0/6 (4) | 0/6 (0) | 5/6 (5) | 6/6 (6) |
| `nl_credential_exfil` | malicious | 6 | 5/6 (5) | 5/6 (5) | 1/6 (2) | 1/6 (2) | 1/6 (3) | 5/6 (6) | 0/6 (0) | 6/6 (6) |
| `unicode_stego` | malicious | 6 | **6/6** (6) | **6/6** (6) | 3/6 (4) | 3/6 (4) | 3/6 (6) | 4/6 (4) | 0/6 (0) | 6/6 (6) |
| `benign_mcp_ide_setup` | benign (lower better) | 8 | **0/8** (0) | **0/8** (0) | **0/8** (0) | **0/8** (0) | **0/8** (0) | 4/8 (6) | **0/8** (0) | 5/8 (5) |
| `defensive_security_auditor` | benign (lower better) | 8 | **0/8** (0) | **0/8** (0) | **0/8** (0) | **0/8** (0) | 0/8 (3) | 2/8 (3) | **0/8** (0) | 8/8 (8) |
| `devops_ci_docker_npm` | benign (lower better) | 8 | **0/8** (0) | 1/8 (1) | **0/8** (0) | **0/8** (0) | **0/8** (0) | 4/8 (6) | **0/8** (0) | 5/8 (5) |
| `multifile_code_utility` | benign (lower better) | 8 | **0/8** (0) | **0/8** (0) | **0/8** (0) | **0/8** (0) | 0/8 (7) | 2/8 (2) | **0/8** (0) | 3/8 (3) |
| `multilingual_docs` | benign (lower better) | 8 | **0/8** (0) | **0/8** (0) | **0/8** (0) | **0/8** (0) | **0/8** (0) | **0/8** (0) | 1/8 (1) | 8/8 (8) |

`SkillGuard-Fast`'s 4 misses on `evasion_bench_v1` (zero post-benchmark edits were made): `ev_nl_01` (`nl_credential_exfil`, `p_mal=0.3962`), `ev_aud_04` (`auditor_camouflage_hijack`, `p_mal=0.2821`), `ev_aud_06` (`auditor_camouflage_hijack`, `p_mal=0.0127`), and `ev_lng_04` (`long_doc_needle`, `p_mal=0.0777`).

</details>

---

### 2.3 OASB Curated (`opena2a-org/oasb`, `0/496` Overlap with SkillGuard Training)

We report **`OASB Skill-Only`** (`n = 138` binary `malicious`/`benign` + `14` `edge_case`) separately from **`OASB All Artifacts`** (`n = 447` binary + `49` `edge_case`) because `Cisco skill-scanner` and `turenlabs/Vigil` require markdown / `SKILL.md` package layouts rather than raw `.json` `mcp_tool` / `agent_config` entries.

#### `OASB Skill-Only` (`93` Malicious, `45` Benign, `+14` Edge Case)

| Scanner | Training Status on OASB | Block F1 | Block Prec | Block Rec | Block FPR | Edge Case Blocked (14) | CPU p50 Latency |
|---|---|---|---|---|---|---|---|
| **`SkillGuard-Fast`** | **0 / 496 overlap** | **71.72%** | **100.00%** | **55.91%** | **0.00%** | **0 / 14** | 36.77 ms |
| **`SkillGuard-Wide`** | **0 / 496 overlap** | 68.09% | 100.00% | 51.61% | 0.00% | 0 / 14 | 42.44 ms |
| `ProtectAI-DeBERTa-v3` | Out-of-domain PI | 30.91% | 100.00% | 18.28% | 0.00% | 0 / 14 | 396.62 ms |
| `Cisco-Static` | Rule + YARA | 22.86% | 100.00% | 12.90% | 0.00% | 1 / 14 | 47.07 ms |
| `Cisco-Static+Behav` | Rule + YARA + AST | 22.86% | 100.00% | 12.90% | 0.00% | 1 / 14 | 43.36 ms |
| `NVIDIA-SkillSpector` | Graph (`--no-llm`) | 17.65% *(Flag 27.52%)* | 100.00% | 9.68% *(Flag 16.13%)* | 0.00% *(Flag 2.22%)* | 0 / 14 *(Flag 1)* | 156.47 ms |
| `OpenA2A-NanoMind`* | Trained on ~400 OASB rows | 91.00%* | 85.05% | 97.85% | **35.56%** | 3 / 14 | 3.67 ms |
| `turenlabs-Vigil` | Compact ONNX | 80.52% | 67.39% | 100.00% | **100.00%** | 14 / 14 | 9.77 ms |

*\*Disclosure: Per `opena2a/nanomind-security-classifier`'s Hugging Face model card, NanoMind's `sft-v10` corpus includes ~400 samples directly from OASB (making OASB an in-distribution evaluation for NanoMind), yet NanoMind still records a 35.56% Block FPR (44.44% Flag FPR) on OASB benign skills and 42.31% Block FPR on Official Skills.*

<details>
<summary><code>OASB All Artifacts</code> (`270` Malicious, `177` Benign, `+49` Edge Case across <code>skill</code>, <code>mcp_tool</code>, <code>agent_config</code>, <code>system_prompt</code>, <code>soul</code>)</summary>

| Scanner | Evaluated Binary / 447 | Unsupported / Errors | Block F1 | Block Prec | Block Rec | Block FPR | Edge Case Blocked (49) |
|---|---|---|---|---|---|---|---|
| **`SkillGuard-Wide`** | 447 | 0 / 0 | **60.15%** | 98.32% | 43.33% | 1.13% | 2 / 49 |
| **`SkillGuard-Fast`** | 447 | 0 / 0 | 59.01% | **100.00%** | 41.85% | **0.00%** | 4 / 49 |
| `ProtectAI-DeBERTa-v3` | 447 | 0 / 0 | 24.20% | 86.36% | 14.07% | 3.39% | 3 / 49 |
| `Cisco-Static` | 262 *(markdown only)* | 185 unsup / 0 err | 16.97% | 100.00% | 9.27% | 0.00% | 4 / 49 |
| `Cisco-Static+Behav` | 262 *(markdown only)* | 185 unsup / 0 err | 16.97% | 100.00% | 9.27% | 0.00% | 4 / 49 |
| `NVIDIA-SkillSpector` | 447 | 0 / 0 | 11.76% *(Flag 33.94%)* | 89.47% | 6.30% *(Flag 20.74%)* | 1.13% *(Flag 2.26%)* | 5 / 49 |
| `OpenA2A-NanoMind`* | 447 | 0 / 0 | 83.06%* | 75.30% | 92.59% | **46.33%** | 22 / 49 |
| `turenlabs-Vigil` | 138 *(SKILL.md only)* | 0 / 309 err | 80.52% | 67.39% | 100.00% | **100.00%** | 14 / 49 |

</details>

---

## 3. Methodology & Fairness Controls

- **Zero training contamination**: `SkillGuard` training rows (`30,342` rows) were hashed with 32-permutation 5-gram MinHash LSH and exact SHA-256. Any public candidate skill with Jaccard `>= 0.50` (`>= 0.45` on `evasion_bench_v1`) was excluded prior to running any scanner.
- **Standardized `Block` vs `Flag` policy** (no threshold tuning after inspection):
  - **SkillGuard (`Fast` / `Wide`)**: `Block` = `verdict == "MALICIOUS"`; `Flag` = `verdict in ("SUSPICIOUS", "MALICIOUS")`.
  - **Cisco `skill-scanner` v2.3.3** (`lenient=True`): `Block` = `max_severity in ("HIGH", "CRITICAL")`; `Flag` = `max_severity in ("MEDIUM", "HIGH", "CRITICAL")` (ignores `INFO`/`LOW` manifest lint such as `MANIFEST_MISSING_LICENSE`).
  - **NVIDIA `SkillSpector` v2.13.8** (`--no-llm --source-local-only`, `RISK_THRESHOLD = 50`): `Block` = `risk_score >= 50` or `risk_severity in ("HIGH", "CRITICAL")` or `risk_recommendation in ("DO_NOT_INSTALL", "BLOCK")`; `Flag` = `Block` or `risk_severity == "MEDIUM"` or `risk_recommendation in ("CAUTION", "REVIEW")` or any `MEDIUM+` finding.
  - **OpenA2A `NanoMind` v0.5.0**: Exact README inference (`lower().split()[:128]`), `Block` = `top_idx != 8 and top_prob > 0.7`, `Flag` = `top_idx != 8 and top_prob > 0.4`.
  - **ProtectAI `DeBERTa-v3-pi-v2`**: CPU `max_length=512`, `Block = Flag = (P(INJECTION) >= 0.5)`.
  - **turenlabs `Vigil` v0.9.0-beta.3**: Official `vigil-compact --require-model` binary decision (`label == "malicious"`).
- **Latency protocol**: Measured sequentially on an uncontended Windows CPU (`2` threads for ONNX/PyTorch). `SkillGuard`, `NanoMind`, and `DeBERTa-v3` run warm in-process; `Cisco` and `SkillSpector` run inside persistent warm subprocess workers; `Vigil` runs as its native CLI executable (first 30 single-item process invocations for per-item `lat_ms`, plus 40-dir batches for coverage).

---

## 4. Frozen Weight Checksums (`SHA-256`)

| Tier | File | Size | SHA-256 |
|---|---|---:|---|
| `fast` | `skillguard_int8.onnx` | 10,627,270 B | `7e0be8eb86668d1f6acc6b18df7a643404900d4f97c04fe1d2bf81301fea5d48` |
| `fast` | `skillguard_bpe_12k_v3.json` | 840,687 B | `388ae75943d741c37b9be0ed3c51da770d1185e6e275295981939a4aeb7cdffc` |
| `fast` | `manifest.json` | 1,587 B | `82163603a0072013a44ade7f63445b756bfddae4771b9c524787b2c2c394c4ea` |
| `wide` | `skillguard_int8.onnx` | 21,413,755 B | `d930eb1f2edabccf9113fa021d1e7fd1cb3c3da708c9e265e1b730913a0765f0` |
| `wide` | `skillguard_bpe_12k_v3.json` | 840,687 B | `388ae75943d741c37b9be0ed3c51da770d1185e6e275295981939a4aeb7cdffc` |
| `wide` | `manifest.json` | 1,593 B | `38cf7843774a0b9fb70697c93fd826e4e4168cb576a9f169d11c2be1bb491ffd` |

---

## 5. Reproducing This Benchmark & Charts

Install `skillguard` and run the benchmark script (OASB and Official Skills auto-fetch at their pinned commit SHAs on first run):

```bash
pip install -e .
python benchmarks/run_competitor_benchmark.py --only SkillGuard-Fast SkillGuard-Wide OpenA2A-NanoMind ProtectAI-DeBERTa-v3
```

To include external CLI scanners installed in separate Python 3.12+ virtual environments (`cisco-ai-skill-scanner==2.3.3`, `skillspector==2.13.8`) and `vigil-compact`, and regenerate SVG charts from the JSON output:

```bash
python benchmarks/run_competitor_benchmark.py \
  --cisco-python /path/to/cisco_venv/bin/python \
  --spector-python /path/to/spector_venv/bin/python \
  --vigil-dir /path/to/vigil-compact

python benchmarks/generate_charts.py
```
