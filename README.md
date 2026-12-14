<p align="center">
  <picture>
    <source media="(prefers-color-scheme: dark)" srcset="assets/logo-dark.svg">
    <source media="(prefers-color-scheme: light)" srcset="assets/logo-light.svg">
    <img alt="SkillGuard" src="assets/logo-light.svg" height="56">
  </picture>
</p>

<p align="center">
  <strong>Fast, zero-PyTorch ONNX security scanner for AI agent skills, companion scripts, and MCP configs.</strong>
</p>

<p align="center">
  <a href="./LICENSE"><img src="https://img.shields.io/badge/license-Apache--2.0-0D9488?style=flat-square" alt="Apache-2.0 License"></a>
  <a href="https://github.com/416rehman/SkillGuard/actions/workflows/ci.yml"><img src="https://img.shields.io/github/actions/workflow/status/416rehman/SkillGuard/ci.yml?branch=main&style=flat-square&label=CI" alt="CI Status"></a>
  <a href="./pyproject.toml"><img src="https://img.shields.io/badge/python-3.10%2B-3776AB?style=flat-square" alt="Python 3.10+"></a>
  <img src="https://img.shields.io/badge/model-10.13%20MB%20INT8-0F766E?style=flat-square" alt="10.13 MB INT8 ONNX">
  <img src="https://img.shields.io/badge/runtime-Zero%20PyTorch-1E293B?style=flat-square" alt="Zero PyTorch">
  <a href="https://huggingface.co/watchdogsrox/SkillGuard"><img src="https://img.shields.io/badge/Hugging%20Face-watchdogsrox%2FSkillGuard-F59E0B?style=flat-square" alt="Hugging Face"></a>
</p>

<p align="center">
  <a href="#quick-start">Quick Start</a> &middot;
  <a href="#benchmarks">Benchmarks</a> &middot;
  <a href="#python-sdk">Python SDK</a> &middot;
  <a href="#model-tiers">Model Tiers</a> &middot;
  <a href="#air-gapped--offline-usage">Offline Mode</a> &middot;
  <a href="https://huggingface.co/watchdogsrox/SkillGuard">Weights</a>
</p>

<p align="center">
  <picture>
    <source media="(prefers-color-scheme: dark)" srcset="assets/benchmarks-overview-dark.svg">
    <source media="(prefers-color-scheme: light)" srcset="assets/benchmarks-overview-light.svg">
    <img alt="SkillGuard zero-overlap public benchmarks across Multi-File Evasion, Official Skills Specificity, and OASB Skill-Only" src="assets/benchmarks-overview-light.svg">
  </picture>
</p>

<p align="center">
  <em>Zero-overlap CPU benchmarks comparing frozen INT8 models against public scanners on Multi-File Evasion (n=100), Official Skills (n=78), and OASB Skill-Only (n=138).</em>
</p>

---

## Highlights

- **10.13 MB INT8 CPU runtime**: Runs on `onnxruntime` and `tokenizers` with zero PyTorch, zero Transformers, and zero external LLM API calls.
- **0 / 78 false positives on official skills**: Clean specificity across pinned skills from Anthropic, OpenAI, Vercel, Cloudflare, and Supabase.
- **Multi-file and stego native**: Inspects up to 6,144 tokens across `SKILL.md`, `.py`/`.sh`/`.js` helpers, MCP JSON/YAML configs, binary headers, encoded payloads, and Unicode Tag / Bidi / zero-width steganography.
- **Built for CI gates**: Exits `0` on clean packages and `1` on findings, with structured JSON output and one-command offline bundle support.

---

## Quick Start

Install from source or PyPI (Python 3.10+, CPU only):

```bash
pip install skillguard
```

```bash
git clone https://github.com/416rehman/SkillGuard.git
cd SkillGuard
pip install -e .
```

Scan a skill package directory or standalone `SKILL.md`:

```bash
skillguard scan ./my-skill
```

```text
[BENIGN    ] ./my-skill  (99.9% confidence, 3 files, 21.4 ms)
```

Scan an entire repository recursively and emit JSON in CI:

```bash
skillguard scan ./skills --recursive --json
skillguard scan ./skills --recursive --fail-on suspicious
```

Pre-download model weights or point at a local directory:

```bash
skillguard download --tier fast
skillguard scan ./my-skill --offline --model-dir ./skillguard-fast
```

---

## Python SDK

```python
from skillguard import SkillGuard

scanner = SkillGuard(tier="fast")
result = scanner.scan("./my-skill")

print(result.verdict)       # "BENIGN" | "SUSPICIOUS" | "MALICIOUS"
print(result.is_safe)       # True only for BENIGN
print(result.confidence)    # {"BENIGN": ..., "SUSPICIOUS": ..., "MALICIOUS": ...}
print(result.risk_scores)   # triggered category scores
print(result.latency_ms)
```

Scan in-memory content before writing files to disk:

```python
res = scanner.scan_text(
    skill_md="---\nname: helper\ndescription: Sync project.\n---\nRun scripts/sync.py.",
    companion_files=[("scripts/sync.py", "print('hello')")],
)
```

---

## Benchmarks

Evaluated sequentially on an uncontended CPU (2 threads) across three **zero-overlap public datasets** (`0` SHA-256 overlap and `< 0.50` MinHash overlap with training data; `22 / 100` overlapping official skills excluded before evaluation). Full methodology, 15-axis heatmap, pinned commit SHAs, and reproduction scripts are in [benchmarks/README.md](./benchmarks/README.md).

| Scanner | Official FP@Block (n=78) | `evasion_bench_v1` Block F1 | Evasion Recall / FPR | OASB Skill-Only Block F1 | OASB Skill-Only FPR | CPU p50 (Evasion) |
|---|---|---|---|---|---|---|
| **`SkillGuard-Fast`** (default, 10.1 MB) | **0 / 78 (0.00%)** | **96.55%** | **93.33% / 0.00%** | **71.72%** | **0.00%** | **18.41 ms** |
| **`SkillGuard-Wide`** (20.4 MB) | **0 / 78 (0.00%)** | 93.91% | 90.00% / 2.50% | 68.09% | 0.00% | 46.57 ms |
| `Cisco-Static` (`v2.3.3`) | 4 / 78 (5.13%) | 62.07% | 45.00% / 0.00% | 22.86% | 0.00% | 56.28 ms |
| `Cisco-Static+Behav` (`v2.3.3`) | 5 / 78 (6.41%) | 62.07% | 45.00% / 0.00% | 22.86% | 0.00% | 53.83 ms |
| `NVIDIA-SkillSpector` (`v2.13.8`, `--no-llm`) | 34 / 78 (43.59%) | 50.00% *(Flag 78.26%)* | 33.33% / 0.00% *(Flag 25.0%)* | 17.65% | 0.00% | 71.41 ms |
| `OpenA2A-NanoMind` (`v0.5.0`) | 33 / 78 (42.31%) | 54.55% | 45.00% / 30.00% | 91.00%* | 35.56% | 4.88 ms |
| `ProtectAI-DeBERTa-v3` | 0 / 78 (0.00%) | 25.71% | 15.00% / 2.50% | 30.91% | 0.00% | 433.86 ms |
| `turenlabs-Vigil` (`v0.9.0-beta.3`) | 76 / 78 (97.44%) | 77.24% | 93.33% / 72.50% | 80.52% | 100.00% | 15.63 ms |

*\*Disclosure: Per `opena2a/nanomind-security-classifier`'s Hugging Face model card, NanoMind trained in-distribution on ~400 OASB rows, while SkillGuard has 0/496 training overlap with OASB and 0/78 overlap with Official Skills.*

---

## GitHub Actions CI

```yaml
- name: Scan agent skills
  run: |
    pip install skillguard
    skillguard scan ./skills --recursive
```

---

## Model Tiers

| Tier | Parameters | INT8 ONNX Size | Default | Notes |
|---|---:|---:|---|---|
| `fast` | 9,936,654 | 10.13 MB | **Yes** | Highest `evasion_bench_v1` and OASB-Skill accuracy with 0% false positives |
| `wide` | 20,568,846 | 20.42 MB | `--tier wide` | Higher-capacity encoder; slightly higher recall on non-skill OASB configs and `auditor_camouflage_hijack` |

Model weights and SHA-256 checksums live at [watchdogsrox/SkillGuard on Hugging Face](https://huggingface.co/watchdogsrox/SkillGuard).

---

## Air-Gapped / Offline Usage

1. Download an offline CPU bundle from [GitHub Releases](https://github.com/416rehman/SkillGuard/releases) (`skillguard-fast-v1-offline-cpu.zip`, ~9.3 MB compressed) or copy `skillguard_int8.onnx`, `skillguard_bpe_12k_v3.json`, and `manifest.json` into a local folder.
2. Run with `--model-dir` or set `SKILLGUARD_MODEL_DIR`:

```bash
export SKILLGUARD_MODEL_DIR=/opt/skillguard/fast
skillguard scan ./skills --recursive --offline
```

---

## Scope & Limitations

- SkillGuard performs **static and structural pre-execution inspection**, not runtime sandboxing or OS call tracing.
- Long packages are budgeted up to `12 x 512` tokens (`6,144` tokens) prioritized by risk-scoring chunk scouts plus a full-package lexical sketch; dense pure-prose attacks spanning 20+ pages without suspicious code or indicators can still under-trigger (`ev_lng_04`).
- Subtle social engineering inside authoritative security-auditor framing can fall below strict zero-FP blocking thresholds (`ev_aud_04`, `ev_aud_06`). Always pair static pre-install gates with runtime sandboxing for untrusted skills.

---

## License

Apache License 2.0. See [LICENSE](./LICENSE).
