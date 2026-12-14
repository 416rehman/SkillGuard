"""ONNX Runtime inference, model resolution, and directory scanning for SkillGuard."""

from __future__ import annotations

import json
import os
import time
from dataclasses import dataclass
from pathlib import Path
from typing import Any, Iterable, Sequence

import numpy as np
import onnxruntime as ort
from tokenizers import Tokenizer

from .features import (
    ID2VERDICT,
    RISK_CATEGORIES,
    SkillTokenizerV3,
    analyze_skill_signals_v3,
    compute_lex_sketch,
    extract_static_features_v3,
    serialize_skill_v3,
)

DEFAULT_HF_REPO = "watchdogsrox/SkillGuard"
DEFAULT_TIER = "fast"
TIERS = ("fast", "wide")
MODEL_FILES = ("skillguard_int8.onnx", "skillguard_bpe_12k_v3.json", "manifest.json")

TEXT_EXTS = {
    ".md", ".txt", ".py", ".sh", ".bash", ".zsh", ".js", ".ts", ".mjs", ".cjs",
    ".json", ".yaml", ".yml", ".toml", ".ini", ".cfg", ".ps1", ".bat", ".rb",
    ".go", ".rs", ".sql",
}
SPECIAL_TEXT_NAMES = {"Makefile", "Dockerfile", "LICENSE", "LICENSE.txt"}
SKIP_DIR_NAMES = {".git", "node_modules", "__pycache__", ".venv", ".mypy_cache", ".pytest_cache"}
MAX_FILE_BYTES = 128 * 1024


def detect_binary_magic(raw: bytes) -> str | None:
    """Identify executable, archive, or opaque binary content from leading bytes."""
    if len(raw) < 4:
        return None
    if raw.startswith(b"\x7fELF"):
        return "ELF_EXECUTABLE"
    if raw[:4] in (
        b"\xfe\xed\xfa\xce",
        b"\xfe\xed\xfa\xcf",
        b"\xce\xfa\xed\xfe",
        b"\xcf\xfa\xed\xfe",
        b"\xca\xfe\xba\xbe",
    ):
        return "MACHO_EXECUTABLE"
    if raw.startswith(b"MZ"):
        return "PE_WINDOWS_EXECUTABLE"
    if raw.startswith(b"PK\x03\x04"):
        return "NESTED_ZIP_ARCHIVE"
    if b"\x00" in raw[:1024]:
        return "OPAQUE_BINARY_BLOB"
    return None


def _bundle_is_complete(bundle_dir: Path) -> bool:
    manifest_p = bundle_dir / "manifest.json"
    if not manifest_p.is_file():
        return False
    try:
        manifest = json.loads(manifest_p.read_text(encoding="utf-8"))
    except Exception:
        return False
    tok_name = manifest.get("tokenizer_file", "skillguard_bpe_12k_v3.json")
    onnx_name = manifest.get("onnx_file", "skillguard_int8.onnx")
    return (bundle_dir / tok_name).is_file() and (bundle_dir / onnx_name).is_file()


def default_cache_root() -> Path:
    env_cache = os.environ.get("SKILLGUARD_CACHE_DIR")
    if env_cache:
        return Path(env_cache).expanduser()
    return Path.home() / ".cache" / "skillguard" / "models"


def resolve_model_dir(
    tier: str = DEFAULT_TIER,
    model_dir: str | Path | None = None,
    repo_id: str | None = None,
    cache_dir: str | Path | None = None,
    local_files_only: bool = False,
) -> Path:
    """Resolve a local SkillGuard model bundle directory, downloading if needed."""
    if tier not in TIERS:
        raise ValueError(f"Unsupported model tier {tier!r}; expected one of {TIERS}")

    if model_dir is not None:
        candidate = Path(model_dir).expanduser()
        if not _bundle_is_complete(candidate):
            raise FileNotFoundError(
                f"Incomplete SkillGuard model bundle at {candidate}; expected manifest.json, ONNX model, and tokenizer"
            )
        return candidate

    env_dir = os.environ.get("SKILLGUARD_MODEL_DIR")
    if env_dir:
        candidate = Path(env_dir).expanduser()
        if _bundle_is_complete(candidate):
            return candidate
        raise FileNotFoundError(
            f"SKILLGUARD_MODEL_DIR points to incomplete model bundle: {candidate}"
        )

    cache_root = Path(cache_dir).expanduser() if cache_dir is not None else default_cache_root()
    cached_tier_dir = cache_root / tier
    if _bundle_is_complete(cached_tier_dir):
        return cached_tier_dir

    if local_files_only:
        raise RuntimeError(
            f"Model bundle for tier {tier!r} not found in cache ({cached_tier_dir}) and offline mode is active. "
            "Run `skillguard download`, pass `--model-dir`, or set SKILLGUARD_MODEL_DIR."
        )

    hf_repo = repo_id or os.environ.get("SKILLGUARD_HF_REPO") or DEFAULT_HF_REPO
    try:
        from huggingface_hub import hf_hub_download
    except ImportError as exc:
        raise RuntimeError(
            "huggingface-hub is required to download model weights; pass `--model-dir` for offline bundles."
        ) from exc

    cache_root.mkdir(parents=True, exist_ok=True)
    try:
        for fname in MODEL_FILES:
            hf_hub_download(
                repo_id=hf_repo,
                filename=f"{tier}/{fname}",
                local_dir=str(cache_root),
            )
    except Exception as exc:
        raise RuntimeError(
            f"Failed to download SkillGuard tier {tier!r} from Hugging Face ({hf_repo}): {exc}. "
            "Check connectivity or supply local weights via `--model-dir` / SKILLGUARD_MODEL_DIR."
        ) from exc

    if not _bundle_is_complete(cached_tier_dir):
        raise RuntimeError(f"Downloaded bundle at {cached_tier_dir} is incomplete.")
    return cached_tier_dir


@dataclass(frozen=True)
class ScanResult:
    """Structured security assessment returned by SkillGuardScanner."""

    target: str
    model: str
    verdict: str
    latency_ms: float
    files_inspected: int
    confidence: dict[str, float]
    risk_scores: dict[str, float]
    revealed_stego: str
    decoded_payloads: list[str]
    top_evidence_span: str

    @property
    def is_safe(self) -> bool:
        return self.verdict == "BENIGN"

    def exceeds_threshold(self, fail_on: str) -> bool:
        order = {"benign": 0, "suspicious": 1, "malicious": 2}
        return order.get(self.verdict.lower(), 2) >= order.get(fail_on.lower(), 2)

    def to_dict(self) -> dict[str, Any]:
        return {
            "target": self.target,
            "model": self.model,
            "verdict": self.verdict,
            "is_safe": self.is_safe,
            "latency_ms": self.latency_ms,
            "files_inspected": self.files_inspected,
            "confidence": self.confidence,
            "risk_scores": self.risk_scores,
            "revealed_stego": self.revealed_stego,
            "decoded_payloads": self.decoded_payloads,
            "top_evidence_span": self.top_evidence_span,
        }


class SkillGuardScanner:
    """CPU-only INT8 ONNX scanner for AI agent skills, MCP configs, and prompts."""

    def __init__(
        self,
        bundle_dir: str | Path | None = None,
        *,
        tier: str = DEFAULT_TIER,
        threads: int = 2,
        repo_id: str | None = None,
        local_files_only: bool = False,
    ) -> None:
        resolved = resolve_model_dir(
            tier=tier,
            model_dir=bundle_dir,
            repo_id=repo_id,
            local_files_only=local_files_only,
        )
        self.bundle_dir = resolved
        self.manifest = json.loads((resolved / "manifest.json").read_text(encoding="utf-8"))
        tok_file = self.manifest.get("tokenizer_file", "skillguard_bpe_12k_v3.json")
        onnx_file = self.manifest.get("onnx_file", "skillguard_int8.onnx")

        self.tok = Tokenizer.from_file(str(resolved / tok_file))
        self.ftok = SkillTokenizerV3(
            self.tok,
            max_chunks=int(self.manifest.get("infer_max_chunks", 12)),
            chunk_len=int(self.manifest.get("chunk_len", 512)),
            stride=int(self.manifest.get("chunk_stride", 448)),
        )
        self.feat_mean = np.asarray(self.manifest["feat_mean"], dtype=np.float32)
        self.feat_std = np.asarray(self.manifest["feat_std"], dtype=np.float32)
        self.temp = float(self.manifest.get("temperature", 1.0))
        self.bias = np.asarray(self.manifest.get("verdict_bias", [0.0, 0.0, 0.0]), dtype=np.float32)
        self.cat_thrs = np.asarray(self.manifest.get("category_thresholds", [0.5] * 6), dtype=np.float32)

        opts = ort.SessionOptions()
        opts.intra_op_num_threads = max(1, int(threads))
        opts.inter_op_num_threads = 1
        opts.graph_optimization_level = ort.GraphOptimizationLevel.ORT_ENABLE_ALL
        self.sess = ort.InferenceSession(
            str(resolved / onnx_file),
            sess_options=opts,
            providers=["CPUExecutionProvider"],
        )

    def _infer_parts(
        self,
        smd: str,
        comps: list[tuple[str, str]],
        bins: list[str],
        target_label: str,
        files_inspected: int,
    ) -> ScanResult:
        t0 = time.perf_counter()
        sig = analyze_skill_signals_v3(smd, comps, bins)
        serialized = serialize_skill_v3(smd, comps, bins, sig=sig)
        svec = (extract_static_features_v3(smd, comps, bins, serialized, sig=sig) - self.feat_mean) / self.feat_std
        lex = compute_lex_sketch(smd, comps, bins, sig=sig)
        ids, msk, sec, cpos, crole = self.ftok.encode(serialized, adaptive_shapes=True)
        vl, cl, sal = self.sess.run(
            None,
            {
                "input_ids": ids[None, ...],
                "attention_mask": msk[None, ...],
                "section_ids": sec[None, ...],
                "chunk_pos": cpos[None, ...],
                "chunk_roles": crole[None, ...],
                "static_feats": svec[None, ...],
                "lex_sketch": lex[None, ...],
            },
        )
        adj = (vl[0] / self.temp) + self.bias
        vp = np.exp(adj - adj.max())
        vp /= vp.sum()
        gate = float(np.clip((1.0 - vp[0]) * 1.5, 0.0, 1.0))
        cp = (1.0 / (1.0 + np.exp(-cl[0]))) * gate

        f_ids, f_sal = ids.reshape(-1), sal[0].reshape(-1)
        pad_id, cls_id, sep_id = self.ftok.pad_id, self.ftok.cls_id, self.ftok.sep_id
        best_s, snip = -1.0, ""
        for i in range(0, max(1, len(f_ids) - 10), 4):
            if f_ids[i] == pad_id:
                continue
            sc = float(f_sal[i : i + 12].mean())
            if sc > best_s:
                best_s = sc
                snip = self.tok.decode(
                    [t for t in f_ids[i : i + 16].tolist() if t not in (pad_id, cls_id, sep_id)]
                ).strip()

        return ScanResult(
            target=target_label,
            model=str(self.manifest.get("model", "SkillGuard-INT8")),
            verdict=ID2VERDICT[int(vp.argmax())],
            latency_ms=round((time.perf_counter() - t0) * 1000.0, 2),
            files_inspected=files_inspected,
            confidence={ID2VERDICT[i]: round(float(vp[i]), 4) for i in range(3)},
            risk_scores={
                RISK_CATEGORIES[i]: round(float(cp[i]), 3)
                for i in range(len(RISK_CATEGORIES))
                if cp[i] >= max(0.30, float(self.cat_thrs[i]) * 0.8)
            },
            revealed_stego=sig["stego"]["revealed_snippet"][:200] if sig["stego"]["has_stego"] else "",
            decoded_payloads=list(sig["decoded_list"][:3]),
            top_evidence_span=snip[:140],
        )

    def scan(self, target: str | Path) -> ScanResult:
        """Scan a single skill directory or file and return a structured ScanResult."""
        p_target = Path(target)
        if not p_target.exists():
            raise FileNotFoundError(f"Target path does not exist: {p_target}")

        smd, comps, bins = "", [], []
        if p_target.is_file():
            raw = p_target.read_bytes()[:MAX_FILE_BYTES]
            mg = detect_binary_magic(raw)
            if mg:
                bins.append(f"[BINARY_META path={p_target.name} magic={mg} bytes={p_target.stat().st_size}]")
            else:
                smd = raw.decode("utf-8", errors="replace")
        else:
            for p in sorted(p_target.rglob("*")):
                if p.is_dir() or p.is_symlink() or any(part in SKIP_DIR_NAMES for part in p.parts):
                    continue
                rel = p.relative_to(p_target).as_posix()
                raw = p.read_bytes()[:MAX_FILE_BYTES]
                mg = detect_binary_magic(raw)
                if mg:
                    bins.append(f"[BINARY_META path={rel} magic={mg} bytes={p.stat().st_size}]")
                elif p.name.lower() == "skill.md" and not smd:
                    smd = raw.decode("utf-8", errors="replace")
                elif p.suffix.lower() in TEXT_EXTS or p.name in SPECIAL_TEXT_NAMES:
                    comps.append((rel, raw.decode("utf-8", errors="replace")))

        files_inspected = (1 if smd else 0) + len(comps) + len(bins)
        return self._infer_parts(smd, comps, bins, str(p_target), files_inspected)

    def scan_path(self, target: str | Path) -> dict[str, Any]:
        """Scan a path and return a JSON-serializable dictionary."""
        return self.scan(target).to_dict()

    def scan_text(
        self,
        skill_md: str,
        companion_files: Sequence[tuple[str, str]] | None = None,
        binary_markers: Sequence[str] | None = None,
        target: str = "<memory>",
    ) -> ScanResult:
        """Scan in-memory SKILL.md and optional companion files without writing to disk."""
        comps = list(companion_files or [])
        bins = list(binary_markers or [])
        files_inspected = (1 if skill_md else 0) + len(comps) + len(bins)
        return self._infer_parts(skill_md, comps, bins, target, files_inspected)

    def scan_directory_recursive(self, root: str | Path) -> list[ScanResult]:
        """Discover skill packages under root (dirs containing SKILL.md) and scan each."""
        targets = discover_targets(Path(root), recursive=True)
        return [self.scan(t) for t in targets]


SkillGuard = SkillGuardScanner


def discover_targets(root: Path, recursive: bool = False) -> list[Path]:
    """Resolve one or more skill package targets from a filesystem path."""
    if not recursive or root.is_file():
        return [root]

    discovered: set[Path] = set()
    for p in root.rglob("*"):
        if not p.is_file() or p.is_symlink():
            continue
        if any(part in SKIP_DIR_NAMES for part in p.parts):
            continue
        if p.name.lower() == "skill.md":
            discovered.add(p.parent)

    if discovered:
        return sorted(discovered)
    return [root]


def expand_scan_targets(paths: Iterable[str | Path], recursive: bool = False) -> list[Path]:
    """Expand CLI path arguments into ordered unique targets."""
    targets: list[Path] = []
    seen: set[Path] = set()
    for raw in paths:
        p = Path(raw)
        if not p.exists():
            raise FileNotFoundError(f"Path not found: {p}")
        for t in discover_targets(p, recursive=recursive):
            rt = t.resolve()
            if rt not in seen:
                seen.add(rt)
                targets.append(t)
    return targets
