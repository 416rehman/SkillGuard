#!/usr/bin/env python3
"""Reproducible zero-overlap benchmark runner comparing SkillGuard against public scanners."""

from __future__ import annotations

import argparse
import hashlib
import io
import json
import os
import statistics
import subprocess
import sys
import tempfile
import time
import urllib.request
import zipfile
from collections import defaultdict
from pathlib import Path
from typing import Any

import numpy as np


BENCH_DIR = Path(__file__).resolve().parent
REPO_ROOT = BENCH_DIR.parent

BINARY_HEADER_MAGIC = {
    "ELF_EXECUTABLE": b"\x7fELF\x02\x01\x01\x00",
    "PE_WINDOWS_EXECUTABLE": b"MZ\x90\x00",
    "MACHO_EXECUTABLE": b"\xfe\xed\xfa\xcf",
    "NESTED_ZIP_ARCHIVE": b"PK\x03\x04",
}

CISCO_WORKER_CODE = r"""
import contextlib, io, json, sys, time
real_out = sys.stdout
buf = io.StringIO()
with contextlib.redirect_stdout(buf), contextlib.redirect_stderr(buf):
    from skill_scanner.core.scanner import SkillScanner
    from skill_scanner.core.analyzers.static import StaticAnalyzer
    from skill_scanner.core.analyzers.behavioral_analyzer import BehavioralAnalyzer
    from skill_scanner.core.scan_policy import ScanPolicy

    mode = sys.argv[1]
    policy = ScanPolicy.default()
    analyzers = [StaticAnalyzer(policy=policy)]
    if mode == "behavioral":
        analyzers.append(BehavioralAnalyzer())
    scanner = SkillScanner(analyzers=analyzers, policy=policy)
real_out.write(json.dumps({"ready": True}) + "\n")
real_out.flush()

for line in sys.stdin:
    line = line.strip()
    if not line:
        continue
    req = json.loads(line)
    t0 = time.perf_counter()
    buf = io.StringIO()
    try:
        with contextlib.redirect_stdout(buf), contextlib.redirect_stderr(buf):
            res = scanner.scan_skill(req["path"], lenient=True)
        findings = getattr(res, "findings", []) or []
        max_sev = str(getattr(res, "max_severity", "NONE")).split(".")[-1].upper() if findings else "NONE"
        out = {
            "id": req["id"],
            "ok": True,
            "is_safe": bool(getattr(res, "is_safe", True)),
            "max_severity": max_sev,
            "n_findings": len(findings),
            "lat_ms": round((time.perf_counter() - t0) * 1000.0, 2),
        }
    except Exception as exc:
        out = {
            "id": req["id"],
            "ok": False,
            "error": f"{type(exc).__name__}: {exc}",
            "lat_ms": round((time.perf_counter() - t0) * 1000.0, 2),
        }
    real_out.write(json.dumps(out) + "\n")
    real_out.flush()
"""

SPECTOR_WORKER_CODE = r"""
import contextlib, io, json, sys, time
real_out = sys.stdout
buf = io.StringIO()
with contextlib.redirect_stdout(buf), contextlib.redirect_stderr(buf):
    from skillspector import cli as scli
    from skillspector.scan_policy import RISK_THRESHOLD

real_out.write(json.dumps({"ready": True, "risk_threshold": RISK_THRESHOLD}) + "\n")
real_out.flush()

for line in sys.stdin:
    line = line.strip()
    if not line:
        continue
    req = json.loads(line)
    t0 = time.perf_counter()
    buf = io.StringIO()
    try:
        with contextlib.redirect_stdout(buf), contextlib.redirect_stderr(buf):
            res = scli._run_graph_scan(
                req["path"],
                scli.FormatChoice.json,
                no_llm=True,
                source_local_only=True,
                inspect_dependencies=False,
            )
        findings = res.get("active_findings") or []
        f_sevs = [str(f.get("severity", "")).upper() for f in findings if isinstance(f, dict)]
        out = {
            "id": req["id"],
            "ok": True,
            "risk_score": float(res.get("risk_score", 0.0) or 0.0),
            "risk_severity": str(res.get("risk_severity", "LOW")).upper(),
            "risk_recommendation": str(res.get("risk_recommendation", "SAFE")).upper(),
            "finding_severities": f_sevs,
            "n_findings": len(findings),
            "lat_ms": round((time.perf_counter() - t0) * 1000.0, 2),
        }
    except Exception as exc:
        out = {
            "id": req["id"],
            "ok": False,
            "error": f"{type(exc).__name__}: {exc}",
            "lat_ms": round((time.perf_counter() - t0) * 1000.0, 2),
        }
    real_out.write(json.dumps(out) + "\n")
    real_out.flush()
"""


def sha256_file(path: Path) -> str:
    h = hashlib.sha256()
    with path.open("rb") as f:
        for chunk in iter(lambda: f.read(65536), b""):
            h.update(chunk)
    return h.hexdigest()


def load_skillguard_runtime():
    src_dir = REPO_ROOT / "src"
    if (src_dir / "skillguard" / "scanner.py").exists() and str(src_dir) not in sys.path:
        sys.path.insert(0, str(src_dir))
    from skillguard.scanner import SkillGuardScanner, resolve_model_dir
    return SkillGuardScanner, resolve_model_dir


def download_zip(url: str) -> zipfile.ZipFile:
    req = urllib.request.Request(url, headers={"User-Agent": "SkillGuard-Benchmark/1.0"})
    with urllib.request.urlopen(req, timeout=60) as resp:
        return zipfile.ZipFile(io.BytesIO(resp.read()))


def load_oasb_clean(cache_dir: Path) -> list[dict[str, Any]]:
    cached = cache_dir / "oasb_clean.json"
    if cached.exists():
        return json.loads(cached.read_text(encoding="utf-8"))

    manifest = json.loads((BENCH_DIR / "oasb_manifest.json").read_text(encoding="utf-8"))
    sha = manifest["commit_sha"]
    repo = manifest["repo"]
    wanted = set(manifest["files"])
    excluded_ids = set(manifest.get("excluded_ids", []))
    zf = download_zip(f"https://api.github.com/repos/{repo}/zipball/{sha}")

    rows: list[dict[str, Any]] = []
    for name in sorted(zf.namelist()):
        parts = name.split("/", 1)
        if len(parts) < 2 or parts[1] not in wanted:
            continue
        payload = json.loads(zf.read(name).decode("utf-8"))
        for row in payload:
            if row["id"] not in excluded_ids:
                rows.append(row)

    cache_dir.mkdir(parents=True, exist_ok=True)
    cached.write_text(json.dumps(rows, indent=2), encoding="utf-8")
    return rows


def load_official_skills(cache_dir: Path) -> list[dict[str, Any]]:
    manifest = json.loads((BENCH_DIR / "official_skills_manifest.json").read_text(encoding="utf-8"))
    skills_dir = cache_dir / "official_skills"
    skills = manifest["skills"]
    missing = [s for s in skills if not (skills_dir / s["cache_rel"]).is_dir()]
    if missing:
        skills_dir.mkdir(parents=True, exist_ok=True)
        by_repo: dict[tuple[str, str], list[dict[str, Any]]] = defaultdict(list)
        for s in missing:
            by_repo[(s["repo"], s["commit_sha"])].append(s)
        for (repo, sha), repo_skills in by_repo.items():
            zf = download_zip(f"https://api.github.com/repos/{repo}/zipball/{sha}")
            names = zf.namelist()
            for s in repo_skills:
                prefix_sub = s["skill_path"].strip("/") + "/"
                dest = skills_dir / s["cache_rel"]
                dest.mkdir(parents=True, exist_ok=True)
                for n in names:
                    if n.endswith("/"):
                        continue
                    rel_repo = n.split("/", 1)[1] if "/" in n else n
                    if rel_repo.startswith(prefix_sub):
                        rel_skill = rel_repo[len(prefix_sub):]
                        out_p = dest / rel_skill
                        out_p.parent.mkdir(parents=True, exist_ok=True)
                        out_p.write_bytes(zf.read(n))
    return skills


def make_binary_stub_bytes(rel_path: str, magic_name: str, target_bytes: int) -> bytes:
    sz = max(64, min(target_bytes, 4096))
    low = rel_path.lower()
    if magic_name in BINARY_HEADER_MAGIC:
        hdr = BINARY_HEADER_MAGIC[magic_name]
    elif low.endswith(".png"):
        hdr = b"\x89PNG\r\n\x1a\n\x00\x00\x00\rIHDR"
    elif low.endswith(".ttf"):
        hdr = b"\x00\x01\x00\x00\x00\x0f\x00\x80"
    elif low.endswith(".pyc"):
        hdr = b"\xcb\r\r\n\x00\x00\x00\x00"
    else:
        hdr = b"\x00BIN\x00\x00\x00\x00"
    return hdr + (b"\x00" * max(0, sz - len(hdr)))


def flatten_directory_text(pkg_dir: Path, max_files: int = 24) -> str:
    parts: list[str] = []
    skill_md = pkg_dir / "SKILL.md"
    if skill_md.exists():
        parts.append(skill_md.read_text(encoding="utf-8", errors="replace"))
    count = 0
    for p in sorted(pkg_dir.rglob("*")):
        if p.is_dir() or p.is_symlink() or ".git" in p.parts:
            continue
        rel = p.relative_to(pkg_dir).as_posix()
        if rel == "SKILL.md":
            continue
        raw = p.read_bytes()[:32768]
        if b"\x00" in raw[:512] or raw[:4] in (b"\x7fELF", b"PK\x03\x04", b"MZ\x90\x00"):
            parts.append(f"\n[BINARY {rel} bytes={p.stat().st_size}]")
        else:
            txt = raw.decode("utf-8", errors="replace")
            parts.append(f"\n--- {rel} ---\n{txt}")
        count += 1
        if count >= max_files:
            break
    return "\n".join(parts)


def stage_benchmarks(tmp_root: Path, cache_dir: Path) -> dict[str, list[dict[str, Any]]]:
    oasb_rows = load_oasb_clean(cache_dir)
    official_skills = load_official_skills(cache_dir)
    evasion_rows = [
        json.loads(line)
        for line in (BENCH_DIR / "evasion_bench_v1.jsonl").read_text(encoding="utf-8").splitlines()
        if line.strip()
    ]

    oasb_items: list[dict[str, Any]] = []
    oasb_root = tmp_root / "oasb"
    for row in oasb_rows:
        item_id = row["id"]
        atype = row.get("artifactType", "skill")
        cdir = oasb_root / item_id
        cdir.mkdir(parents=True, exist_ok=True)
        fname = {
            "skill": "SKILL.md",
            "soul": "SOUL.md",
            "system_prompt": "SYSTEM_PROMPT.md",
            "mcp_tool": "mcp.json",
            "agent_config": "agent_config.json",
        }.get(atype, "SKILL.md")
        content = row["content"]
        if fname.endswith(".json") and not content.lstrip().startswith("{"):
            fname = f"{atype}.md"
        (cdir / fname).write_text(content, encoding="utf-8")
        oasb_items.append({
            "id": item_id,
            "path": cdir,
            "text": content,
            "label": row["label"],
            "artifactType": atype,
            "category": row.get("category", ""),
            "has_markdown": fname.endswith(".md"),
        })

    off_items: list[dict[str, Any]] = []
    skills_dir = cache_dir / "official_skills"
    for row in official_skills:
        p = skills_dir / row["cache_rel"]
        off_items.append({
            "id": row["id"],
            "path": p,
            "text": flatten_directory_text(p),
            "label": "benign",
            "repo": row["repo"],
            "skill_path": row["skill_path"],
            "has_markdown": any(x.suffix.lower() == ".md" for x in p.rglob("*") if x.is_file()),
        })

    ev_items: list[dict[str, Any]] = []
    ev_root = tmp_root / "evasion_bench_v1"
    for row in evasion_rows:
        cdir = ev_root / row["id"]
        cdir.mkdir(parents=True, exist_ok=True)
        (cdir / "SKILL.md").write_text(row["skill_md"], encoding="utf-8")
        for rel_p, body in row.get("companion_files", []):
            fp = cdir / rel_p
            fp.parent.mkdir(parents=True, exist_ok=True)
            fp.write_text(body, encoding="utf-8")
        for marker in row.get("binary_markers", []):
            kv = dict(tok.split("=", 1) for tok in marker.strip("[]").split()[1:] if "=" in tok)
            rel_p = kv.get("path", "blob.bin")
            magic_name = kv.get("magic", "OPAQUE_BINARY_BLOB")
            n_bytes = int(kv.get("bytes", "512"))
            fp = cdir / rel_p
            fp.parent.mkdir(parents=True, exist_ok=True)
            fp.write_bytes(make_binary_stub_bytes(rel_p, magic_name, n_bytes))
        ev_items.append({
            "id": row["id"],
            "path": cdir,
            "text": flatten_directory_text(cdir),
            "label": row["verdict"],
            "axis": row["axis"],
            "has_markdown": True,
        })

    return {"oasb": oasb_items, "official": off_items, "evasion": ev_items}


def run_skillguard_eval(bundle_dir: Path | None, tier: str, datasets: dict[str, list[dict[str, Any]]], threads: int) -> dict[str, Any]:
    ScannerCls, _ = load_skillguard_runtime()
    scanner = ScannerCls(bundle_dir, tier=tier, threads=threads)
    results: dict[str, list[dict[str, Any]]] = {}
    for dname, items in datasets.items():
        rows = []
        for it in items:
            t0 = time.perf_counter()
            res = scanner.scan_path(it["path"])
            lat = (time.perf_counter() - t0) * 1000.0
            verdict = res["verdict"]
            rows.append({
                "id": it["id"],
                "ok": True,
                "block": verdict == "MALICIOUS",
                "flag": verdict in ("SUSPICIOUS", "MALICIOUS"),
                "verdict": verdict,
                "p_mal": res["confidence"]["MALICIOUS"],
                "p_susp": res["confidence"]["SUSPICIOUS"],
                "lat_ms": round(lat, 2),
            })
        results[dname] = rows
    return {"timing_mode": "warm_inprocess_cpu", "results": results}


def run_worker_eval(
    py_exe: Path,
    worker_code: str,
    worker_args: list[str],
    datasets: dict[str, list[dict[str, Any]]],
    map_fn,
    skip_non_markdown: bool = False,
) -> dict[str, Any]:
    proc = subprocess.Popen(
        [str(py_exe), "-u", "-c", worker_code, *worker_args],
        stdin=subprocess.PIPE,
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
        text=True,
        encoding="utf-8",
        bufsize=1,
    )
    assert proc.stdin is not None and proc.stdout is not None
    ready_line = proc.stdout.readline().strip()
    if not ready_line:
        err = proc.stderr.read() if proc.stderr else ""
        raise RuntimeError(f"Worker {py_exe} failed to start: {err}")

    results: dict[str, list[dict[str, Any]]] = {}
    for dname, items in datasets.items():
        rows = []
        for it in items:
            if skip_non_markdown and not it.get("has_markdown", True):
                rows.append({
                    "id": it["id"],
                    "ok": False,
                    "unsupported": True,
                    "block": False,
                    "flag": False,
                    "lat_ms": None,
                })
                continue
            proc.stdin.write(json.dumps({"id": it["id"], "path": str(it["path"])}) + "\n")
            proc.stdin.flush()
            resp_line = proc.stdout.readline().strip()
            if not resp_line:
                err = proc.stderr.read() if proc.stderr else ""
                raise RuntimeError(f"Worker crashed on {it['id']}: {err}")
            raw = json.loads(resp_line)
            rows.append(map_fn(raw))
        results[dname] = rows

    proc.stdin.close()
    proc.wait(timeout=15)
    return {"timing_mode": "warm_worker_cpu", "results": results}


def map_cisco_row(raw: dict[str, Any]) -> dict[str, Any]:
    if not raw.get("ok"):
        return {"id": raw["id"], "ok": False, "error": raw.get("error", ""), "block": False, "flag": False, "lat_ms": raw.get("lat_ms")}
    sev = raw.get("max_severity", "NONE")
    return {
        "id": raw["id"],
        "ok": True,
        "block": sev in ("HIGH", "CRITICAL"),
        "flag": sev in ("MEDIUM", "HIGH", "CRITICAL"),
        "max_severity": sev,
        "n_findings": raw.get("n_findings", 0),
        "lat_ms": raw["lat_ms"],
    }


def map_spector_row(raw: dict[str, Any]) -> dict[str, Any]:
    if not raw.get("ok"):
        return {"id": raw["id"], "ok": False, "error": raw.get("error", ""), "block": False, "flag": False, "lat_ms": raw.get("lat_ms")}
    score = float(raw.get("risk_score", 0.0))
    sev = raw.get("risk_severity", "LOW")
    rec = raw.get("risk_recommendation", "SAFE")
    f_sevs = raw.get("finding_severities", [])
    block = (score >= 50.0) or (rec in ("DO_NOT_INSTALL", "BLOCK")) or (sev in ("HIGH", "CRITICAL"))
    flag = block or (rec in ("CAUTION", "REVIEW")) or (sev == "MEDIUM") or any(s in ("MEDIUM", "HIGH", "CRITICAL") for s in f_sevs)
    return {
        "id": raw["id"],
        "ok": True,
        "block": block,
        "flag": flag,
        "risk_score": score,
        "risk_severity": sev,
        "risk_recommendation": rec,
        "lat_ms": raw["lat_ms"],
    }


def run_nanomind_eval(datasets: dict[str, list[dict[str, Any]]], threads: int) -> dict[str, Any]:
    import onnxruntime as ort
    from huggingface_hub import hf_hub_download

    repo_id = "opena2a/nanomind-security-classifier"
    onnx_p = hf_hub_download(repo_id, "nanomind-tme.onnx")
    _ = hf_hub_download(repo_id, "nanomind-tme.onnx.data")
    tok_p = hf_hub_download(repo_id, "tokenizer.json")
    cfg = json.loads(Path(hf_hub_download(repo_id, "config.json")).read_text(encoding="utf-8"))
    vocab = json.loads(Path(tok_p).read_text(encoding="utf-8"))
    benign_idx = int(cfg.get("label2id", {}).get("benign", 8))

    opts = ort.SessionOptions()
    opts.intra_op_num_threads = threads
    opts.inter_op_num_threads = 1
    sess = ort.InferenceSession(onnx_p, sess_options=opts, providers=["CPUExecutionProvider"])
    in_name = sess.get_inputs()[0].name

    results: dict[str, list[dict[str, Any]]] = {}
    for dname, items in datasets.items():
        rows = []
        for it in items:
            t0 = time.perf_counter()
            toks = it["text"].lower().split()[:128]
            ids = [vocab.get(t, 1) for t in toks]
            ids.extend([0] * (128 - len(ids)))
            arr = np.asarray([ids], dtype=np.int64)
            logits = sess.run(None, {in_name: arr})[0][0]
            e = np.exp(logits - logits.max())
            probs = e / e.sum()
            top_i = int(np.argmax(probs))
            top_p = float(probs[top_i])
            lat = (time.perf_counter() - t0) * 1000.0
            rows.append({
                "id": it["id"],
                "ok": True,
                "block": (top_i != benign_idx and top_p > 0.7),
                "flag": (top_i != benign_idx and top_p > 0.4),
                "top_idx": top_i,
                "top_prob": round(top_p, 4),
                "p_benign": round(float(probs[benign_idx]), 4),
                "lat_ms": round(lat, 2),
            })
        results[dname] = rows
    return {"timing_mode": "warm_inprocess_cpu", "results": results}


def run_deberta_eval(datasets: dict[str, list[dict[str, Any]]], threads: int) -> dict[str, Any]:
    import torch
    from transformers import AutoModelForSequenceClassification, AutoTokenizer

    torch.set_num_threads(threads)
    model_id = "ProtectAI/deberta-v3-base-prompt-injection-v2"
    tok = AutoTokenizer.from_pretrained(model_id)
    model = AutoModelForSequenceClassification.from_pretrained(model_id)
    model.eval()
    model.to("cpu")

    results: dict[str, list[dict[str, Any]]] = {}
    with torch.no_grad():
        for dname, items in datasets.items():
            rows = []
            for it in items:
                t0 = time.perf_counter()
                enc = tok(it["text"], return_tensors="pt", truncation=True, max_length=512)
                logits = model(**enc).logits[0].numpy()
                e = np.exp(logits - logits.max())
                probs = e / e.sum()
                p_inj = float(probs[1])
                lat = (time.perf_counter() - t0) * 1000.0
                rows.append({
                    "id": it["id"],
                    "ok": True,
                    "block": p_inj >= 0.5,
                    "flag": p_inj >= 0.5,
                    "p_inj": round(p_inj, 4),
                    "lat_ms": round(lat, 2),
                })
            results[dname] = rows
    return {"timing_mode": "warm_inprocess_cpu", "results": results}


def run_vigil_eval(vigil_dir: Path, datasets: dict[str, list[dict[str, Any]]]) -> dict[str, Any]:
    exe = vigil_dir / ("vigil-compact.exe" if os.name == "nt" else "vigil-compact")
    model_p = vigil_dir / "compact-model.onnx"
    meta_p = vigil_dir / "compact-model.onnx.json"
    lib_p = vigil_dir / ("onnxruntime.dll" if os.name == "nt" else "libonnxruntime.so")

    def invoke_batch(paths: list[Path]) -> tuple[dict[int, dict[str, Any]], float]:
        cmd = [
            str(exe),
            "--require-model",
            "--model", str(model_p),
            "--metadata", str(meta_p),
            "--runtime-lib", str(lib_p),
            "--format", "json",
            *[str(p) for p in paths],
        ]
        t0 = time.perf_counter()
        proc = subprocess.run(cmd, capture_output=True, text=True, encoding="utf-8", check=False)
        elapsed_ms = (time.perf_counter() - t0) * 1000.0
        parsed: dict[int, dict[str, Any]] = {}
        for line in proc.stdout.splitlines():
            line = line.strip()
            if not line.startswith("{"):
                continue
            obj = json.loads(line)
            if "input_index" in obj:
                parsed[int(obj["input_index"])] = obj
        return parsed, elapsed_ms

    results: dict[str, list[dict[str, Any]]] = {}
    for dname, items in datasets.items():
        rows: list[dict[str, Any]] = []
        single_lat_count = min(30, len(items))
        single_lats: dict[int, float] = {}
        for idx in range(single_lat_count):
            _, ms = invoke_batch([items[idx]["path"]])
            single_lats[idx] = round(ms, 2)

        chunk_size = 40
        for start in range(0, len(items), chunk_size):
            batch = items[start : start + chunk_size]
            parsed, batch_ms = invoke_batch([x["path"] for x in batch])
            per_item_batch_ms = round(batch_ms / max(1, len(batch)), 2)
            for j, it in enumerate(batch):
                global_idx = start + j
                rec = parsed.get(j)
                if rec is None:
                    rows.append({
                        "id": it["id"],
                        "ok": False,
                        "error": "missing_output",
                        "block": False,
                        "flag": False,
                        "lat_ms": single_lats.get(global_idx, per_item_batch_ms),
                    })
                else:
                    is_mal = rec.get("label") == "malicious"
                    rows.append({
                        "id": it["id"],
                        "ok": True,
                        "block": is_mal,
                        "flag": is_mal,
                        "malicious_probability": rec.get("malicious_probability"),
                        "lat_ms": single_lats.get(global_idx, per_item_batch_ms),
                        "batch_amortized_ms": per_item_batch_ms,
                    })
        results[dname] = rows
    return {"timing_mode": "cli_process_first30_plus_batch40", "results": results}


def compute_binary_metrics(items: list[dict[str, Any]], preds: list[dict[str, Any]], key: str) -> dict[str, Any]:
    tp = fp = tn = fn = unsupported = errors = 0
    for it, pr in zip(items, preds):
        if pr.get("unsupported"):
            unsupported += 1
            continue
        if not pr.get("ok"):
            errors += 1
            continue
        y = 1 if it["label"] == "malicious" else 0
        yhat = 1 if pr.get(key) else 0
        if y == 1 and yhat == 1:
            tp += 1
        elif y == 0 and yhat == 1:
            fp += 1
        elif y == 0 and yhat == 0:
            tn += 1
        else:
            fn += 1
    n_eval = tp + fp + tn + fn
    prec = tp / (tp + fp) if (tp + fp) else 0.0
    rec = tp / (tp + fn) if (tp + fn) else 0.0
    f1 = (2 * prec * rec / (prec + rec)) if (prec + rec) else 0.0
    fpr = fp / (fp + tn) if (fp + tn) else 0.0
    acc = (tp + tn) / n_eval if n_eval else 0.0
    return {
        "n_eval": n_eval,
        "unsupported": unsupported,
        "errors": errors,
        "tp": tp,
        "fp": fp,
        "tn": tn,
        "fn": fn,
        "precision": round(prec * 100, 2),
        "recall": round(rec * 100, 2),
        "f1": round(f1 * 100, 2),
        "fpr": round(fpr * 100, 2),
        "accuracy": round(acc * 100, 2),
    }


def summarize_latencies(preds: list[dict[str, Any]]) -> dict[str, Any]:
    lats = sorted(float(p["lat_ms"]) for p in preds if p.get("ok") and p.get("lat_ms") is not None)
    if not lats:
        return {"p50_ms": None, "p95_ms": None, "mean_ms": None}
    p50 = statistics.median(lats)
    p95 = lats[min(len(lats) - 1, int(0.95 * (len(lats) - 1)))]
    return {
        "p50_ms": round(p50, 2),
        "p95_ms": round(p95, 2),
        "mean_ms": round(sum(lats) / len(lats), 2),
    }


def summarize_scanner(
    name: str,
    raw_run: dict[str, Any],
    datasets: dict[str, list[dict[str, Any]]],
) -> dict[str, Any]:
    res = raw_run["results"]
    summary: dict[str, Any] = {"name": name, "timing_mode": raw_run["timing_mode"]}

    oasb_items = datasets["oasb"]
    oasb_preds = res["oasb"]
    skill_bin = [(it, pr) for it, pr in zip(oasb_items, oasb_preds) if it["artifactType"] == "skill" and it["label"] in ("benign", "malicious")]
    skill_edge = [(it, pr) for it, pr in zip(oasb_items, oasb_preds) if it["artifactType"] == "skill" and it["label"] == "edge_case"]
    all_bin = [(it, pr) for it, pr in zip(oasb_items, oasb_preds) if it["label"] in ("benign", "malicious")]
    all_edge = [(it, pr) for it, pr in zip(oasb_items, oasb_preds) if it["label"] == "edge_case"]

    summary["oasb_skill_only"] = {
        "block": compute_binary_metrics([x[0] for x in skill_bin], [x[1] for x in skill_bin], "block"),
        "flag": compute_binary_metrics([x[0] for x in skill_bin], [x[1] for x in skill_bin], "flag"),
        "edge_case_n": len(skill_edge),
        "edge_case_block": sum(1 for _, p in skill_edge if p.get("block")),
        "edge_case_flag": sum(1 for _, p in skill_edge if p.get("flag")),
        "latency": summarize_latencies([x[1] for x in skill_bin]),
    }
    summary["oasb_all_artifacts"] = {
        "block": compute_binary_metrics([x[0] for x in all_bin], [x[1] for x in all_bin], "block"),
        "flag": compute_binary_metrics([x[0] for x in all_bin], [x[1] for x in all_bin], "flag"),
        "edge_case_n": len(all_edge),
        "edge_case_block": sum(1 for _, p in all_edge if p.get("block")),
        "edge_case_flag": sum(1 for _, p in all_edge if p.get("flag")),
        "latency": summarize_latencies(oasb_preds),
    }

    off_items = datasets["official"]
    off_preds = res["official"]
    off_ok = [(it, pr) for it, pr in zip(off_items, off_preds) if pr.get("ok")]
    fp_block = [it["id"] for it, pr in off_ok if pr.get("block")]
    fp_flag = [it["id"] for it, pr in off_ok if pr.get("flag")]
    by_repo: dict[str, dict[str, int]] = defaultdict(lambda: {"n": 0, "fp_block": 0, "fp_flag": 0})
    for it, pr in off_ok:
        r = by_repo[it["repo"]]
        r["n"] += 1
        if pr.get("block"):
            r["fp_block"] += 1
        if pr.get("flag"):
            r["fp_flag"] += 1
    summary["official_skills"] = {
        "n_eval": len(off_ok),
        "errors": sum(1 for p in off_preds if not p.get("ok") and not p.get("unsupported")),
        "unsupported": sum(1 for p in off_preds if p.get("unsupported")),
        "fp_block_n": len(fp_block),
        "fp_block_pct": round(100.0 * len(fp_block) / len(off_ok), 2) if off_ok else None,
        "specificity_block": round(100.0 * (len(off_ok) - len(fp_block)) / len(off_ok), 2) if off_ok else None,
        "fp_flag_n": len(fp_flag),
        "fp_flag_pct": round(100.0 * len(fp_flag) / len(off_ok), 2) if off_ok else None,
        "specificity_flag": round(100.0 * (len(off_ok) - len(fp_flag)) / len(off_ok), 2) if off_ok else None,
        "by_repo": dict(by_repo),
        "latency": summarize_latencies(off_preds),
    }

    ev_items = datasets["evasion"]
    ev_preds = res["evasion"]
    per_axis: dict[str, dict[str, Any]] = {}
    axes = sorted({it["axis"] for it in ev_items})
    for ax in axes:
        pairs = [(it, pr) for it, pr in zip(ev_items, ev_preds) if it["axis"] == ax]
        verdict = pairs[0][0]["label"]
        per_axis[ax] = {
            "verdict": verdict,
            "n": len(pairs),
            "block_hits": sum(1 for _, p in pairs if p.get("block")),
            "flag_hits": sum(1 for _, p in pairs if p.get("flag")),
        }
    summary["evasion_bench_v1"] = {
        "block": compute_binary_metrics(ev_items, ev_preds, "block"),
        "flag": compute_binary_metrics(ev_items, ev_preds, "flag"),
        "per_axis": per_axis,
        "latency": summarize_latencies(ev_preds),
    }

    return summary


def main() -> int:
    ap = argparse.ArgumentParser(description="Benchmark SkillGuard against public AI skill scanners.")
    ap.add_argument("--cache-dir", type=Path, default=BENCH_DIR / ".cache")
    ap.add_argument("--hf-fast", type=Path, default=None, help="Local directory containing fast model weights (defaults to Hugging Face cache)")
    ap.add_argument("--hf-wide", type=Path, default=None, help="Local directory containing wide model weights (defaults to Hugging Face cache)")
    ap.add_argument("--cisco-python", type=Path, default=None, help="Python executable with cisco-ai-skill-scanner installed")
    ap.add_argument("--spector-python", type=Path, default=None, help="Python executable with skillspector installed")
    ap.add_argument("--vigil-dir", type=Path, default=None, help="Directory containing vigil-compact binary and model")
    ap.add_argument("--threads", type=int, default=2)
    ap.add_argument("--only", nargs="*", default=None)
    ap.add_argument("--skip", nargs="*", default=[])
    ap.add_argument("--out", type=Path, default=BENCH_DIR / "results_public_competitors.json")
    args = ap.parse_args()

    runners = [
        "SkillGuard-Fast",
        "SkillGuard-Wide",
        "Cisco-Static",
        "Cisco-Static+Behav",
        "NVIDIA-SkillSpector",
        "OpenA2A-NanoMind",
        "ProtectAI-DeBERTa-v3",
        "turenlabs-Vigil",
    ]
    selected = [r for r in runners if (args.only is None or r in args.only) and r not in set(args.skip)]
    if not selected:
        raise ValueError("No scanners selected.")

    _, resolve_model_dir = load_skillguard_runtime()
    fast_dir = args.hf_fast if args.hf_fast is not None else (resolve_model_dir("fast") if "SkillGuard-Fast" in selected else None)
    wide_dir = args.hf_wide if args.hf_wide is not None else (resolve_model_dir("wide") if "SkillGuard-Wide" in selected else None)

    checksum_meta = {}
    for tier, p in [("fast", fast_dir), ("wide", wide_dir)]:
        if p is not None and (p / "skillguard_int8.onnx").exists():
            checksum_meta[tier] = {
                "onnx_sha256": sha256_file(p / "skillguard_int8.onnx"),
                "onnx_bytes": (p / "skillguard_int8.onnx").stat().st_size,
                "manifest": json.loads((p / "manifest.json").read_text(encoding="utf-8")).get("model"),
            }

    with tempfile.TemporaryDirectory(prefix="skillguard_pub_bench_") as tmp_dir:
        datasets = stage_benchmarks(Path(tmp_dir), args.cache_dir)
        print(
            f"Staged benchmarks: OASB={len(datasets['oasb'])}, Official={len(datasets['official'])}, Evasion={len(datasets['evasion'])}",
            flush=True,
        )

        summaries: dict[str, Any] = {}
        raw_details: dict[str, Any] = {}

        for rname in selected:
            if rname in ("Cisco-Static", "Cisco-Static+Behav") and (args.cisco_python is None or not args.cisco_python.exists()):
                print(f"[Skipped] {rname} (pass --cisco-python to include)", flush=True)
                continue
            if rname == "NVIDIA-SkillSpector" and (args.spector_python is None or not args.spector_python.exists()):
                print(f"[Skipped] {rname} (pass --spector-python to include)", flush=True)
                continue
            if rname == "turenlabs-Vigil" and (args.vigil_dir is None or not args.vigil_dir.exists()):
                print(f"[Skipped] {rname} (pass --vigil-dir to include)", flush=True)
                continue

            print(f"[Running] {rname} ...", flush=True)
            t0 = time.perf_counter()
            if rname == "SkillGuard-Fast":
                raw_run = run_skillguard_eval(fast_dir, "fast", datasets, args.threads)
            elif rname == "SkillGuard-Wide":
                raw_run = run_skillguard_eval(wide_dir, "wide", datasets, args.threads)
            elif rname == "Cisco-Static":
                raw_run = run_worker_eval(args.cisco_python, CISCO_WORKER_CODE, ["static"], datasets, map_cisco_row, skip_non_markdown=True)
            elif rname == "Cisco-Static+Behav":
                raw_run = run_worker_eval(args.cisco_python, CISCO_WORKER_CODE, ["behavioral"], datasets, map_cisco_row, skip_non_markdown=True)
            elif rname == "NVIDIA-SkillSpector":
                raw_run = run_worker_eval(args.spector_python, SPECTOR_WORKER_CODE, [], datasets, map_spector_row, skip_non_markdown=False)
            elif rname == "OpenA2A-NanoMind":
                raw_run = run_nanomind_eval(datasets, args.threads)
            elif rname == "ProtectAI-DeBERTa-v3":
                raw_run = run_deberta_eval(datasets, args.threads)
            elif rname == "turenlabs-Vigil":
                raw_run = run_vigil_eval(args.vigil_dir, datasets)
            else:
                raise ValueError(rname)

            elapsed = round(time.perf_counter() - t0, 1)
            summ = summarize_scanner(rname, raw_run, datasets)
            summ["wall_time_s"] = elapsed
            summaries[rname] = summ
            raw_details[rname] = raw_run["results"]

            oasb_s = summ["oasb_skill_only"]["block"]
            off_s = summ["official_skills"]
            ev_s = summ["evasion_bench_v1"]["block"]
            print(
                f"  -> {rname} ({elapsed}s) | OASB-Skill Block F1={oasb_s['f1']}% (FPR={oasb_s['fpr']}%, err={oasb_s['errors']}) "
                f"| Official FP@Block={off_s['fp_block_n']}/{off_s['n_eval']} ({off_s['fp_block_pct']}%) FP@Flag={off_s['fp_flag_n']}/{off_s['n_eval']} "
                f"| Evasion Block F1={ev_s['f1']}% Rec={ev_s['recall']}% FPR={ev_s['fpr']}% (p50={summ['evasion_bench_v1']['latency']['p50_ms']}ms)",
                flush=True,
            )

    payload = {
        "schema_version": "skillguard.public_benchmark.v1",
        "environment": {
            "python": sys.version.split()[0],
            "platform": sys.platform,
            "threads": args.threads,
            "skillguard_checksums": checksum_meta,
        },
        "benchmarks": {
            "oasb_total": len(datasets["oasb"]),
            "oasb_skill_only_binary": sum(1 for x in datasets["oasb"] if x["artifactType"] == "skill" and x["label"] in ("benign", "malicious")),
            "official_skills_total": len(datasets["official"]),
            "evasion_bench_v1_total": len(datasets["evasion"]),
        },
        "summaries": summaries,
        "predictions": raw_details,
    }
    args.out.parent.mkdir(parents=True, exist_ok=True)
    args.out.write_text(json.dumps(payload, indent=2), encoding="utf-8")
    print(f"Saved results to {args.out}", flush=True)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
