"""Command-line interface for SkillGuard."""

from __future__ import annotations

import argparse
import json
import sys
from pathlib import Path
from typing import Sequence

from .scanner import (
    DEFAULT_TIER,
    TIERS,
    ScanResult,
    SkillGuardScanner,
    expand_scan_targets,
    resolve_model_dir,
)


def _format_human_result(res: ScanResult, quiet: bool = False) -> str:
    top_p = res.confidence.get(res.verdict, 0.0) * 100.0
    head = f"[{res.verdict:<10}] {res.target}  ({top_p:.1f}% confidence, {res.files_inspected} files, {res.latency_ms:.1f} ms)"
    if quiet or res.is_safe:
        return head

    lines = [head]
    if res.risk_scores:
        risks = ", ".join(f"{k}={v:.2f}" for k, v in sorted(res.risk_scores.items(), key=lambda kv: -kv[1]))
        lines.append(f"  risks:    {risks}")
    if res.revealed_stego:
        lines.append(f"  stego:    {res.revealed_stego}")
    if res.decoded_payloads:
        lines.append(f"  decoded:  {'; '.join(res.decoded_payloads[:2])}")
    if res.top_evidence_span:
        lines.append(f"  evidence: {res.top_evidence_span}")
    return "\n".join(lines)


def _run_scan(args: argparse.Namespace) -> int:
    try:
        targets = expand_scan_targets(args.paths, recursive=args.recursive)
    except FileNotFoundError as exc:
        print(f"error: {exc}", file=sys.stderr)
        return 2

    try:
        scanner = SkillGuardScanner(
            bundle_dir=args.model_dir,
            tier=args.tier,
            threads=args.threads,
            repo_id=args.repo_id,
            local_files_only=args.offline,
        )
    except Exception as exc:
        print(f"error: {exc}", file=sys.stderr)
        return 2

    results = [scanner.scan(t) for t in targets]
    flagged = [r for r in results if r.exceeds_threshold(args.fail_on)]

    if args.json:
        if len(results) == 1 and not args.recursive:
            payload = results[0].to_dict()
        else:
            counts = {"benign": 0, "suspicious": 0, "malicious": 0}
            for r in results:
                counts[r.verdict.lower()] = counts.get(r.verdict.lower(), 0) + 1
            payload = {
                "results": [r.to_dict() for r in results],
                "summary": {
                    "total": len(results),
                    **counts,
                    "failed": len(flagged),
                    "fail_on": args.fail_on,
                },
            }
        print(json.dumps(payload, indent=2))
    else:
        for res in results:
            print(_format_human_result(res, quiet=args.quiet))
        if len(results) > 1:
            n_ben = sum(1 for r in results if r.verdict == "BENIGN")
            n_susp = sum(1 for r in results if r.verdict == "SUSPICIOUS")
            n_mal = sum(1 for r in results if r.verdict == "MALICIOUS")
            print(
                f"Summary: {len(results)} scanned | {n_ben} benign, {n_susp} suspicious, {n_mal} malicious "
                f"(exit fail_on={args.fail_on})"
            )

    return 1 if flagged else 0


def _run_download(args: argparse.Namespace) -> int:
    tiers = TIERS if args.tier == "all" else (args.tier,)
    try:
        for t in tiers:
            dest = resolve_model_dir(
                tier=t,
                repo_id=args.repo_id,
                cache_dir=args.cache_dir,
            )
            print(f"Ready [{t}]: {dest}")
    except Exception as exc:
        print(f"error: {exc}", file=sys.stderr)
        return 2
    return 0


def build_parser() -> argparse.ArgumentParser:
    from . import __version__

    ap = argparse.ArgumentParser(
        prog="skillguard",
        description="Fast CPU-only ONNX security scanner for AI agent skills and MCP configurations.",
    )
    ap.add_argument("--version", action="version", version=f"%(prog)s {__version__}")

    sub = ap.add_subparsers(dest="command", required=True)

    scan_p = sub.add_parser("scan", help="Scan one or more skill directories or files.")
    scan_p.add_argument("paths", nargs="+", type=Path, help="Skill directory or file paths to scan.")
    scan_p.add_argument("--tier", choices=TIERS, default=DEFAULT_TIER, help="Model tier (default: fast).")
    scan_p.add_argument("--model-dir", type=Path, default=None, help="Path to local model bundle directory.")
    scan_p.add_argument("-r", "--recursive", action="store_true", help="Discover nested skill packages containing SKILL.md.")
    scan_p.add_argument("--fail-on", choices=("malicious", "suspicious"), default="malicious", help="Verdict threshold that triggers exit code 1.")
    scan_p.add_argument("--threads", type=int, default=2, help="CPU intra-op threads for ONNX Runtime (default: 2).")
    scan_p.add_argument("--repo-id", default=None, help="Override Hugging Face model repository ID.")
    scan_p.add_argument("--offline", action="store_true", help="Fail instead of downloading weights from Hugging Face.")
    scan_p.add_argument("--json", action="store_true", help="Emit structured JSON output.")
    scan_p.add_argument("-q", "--quiet", action="store_true", help="Show one-line verdicts without evidence details.")
    scan_p.set_defaults(func=_run_scan)

    dl_p = sub.add_parser("download", help="Pre-download ONNX model weights into the local cache.")
    dl_p.add_argument("--tier", choices=(*TIERS, "all"), default=DEFAULT_TIER, help="Model tier to download (default: fast).")
    dl_p.add_argument("--repo-id", default=None, help="Override Hugging Face model repository ID.")
    dl_p.add_argument("--cache-dir", type=Path, default=None, help="Override model cache directory.")
    dl_p.set_defaults(func=_run_download)

    return ap


def main(argv: Sequence[str] | None = None) -> int:
    parser = build_parser()
    args = parser.parse_args(list(argv) if argv is not None else None)
    return int(args.func(args))


if __name__ == "__main__":
    raise SystemExit(main())
