#!/usr/bin/env python3
"""Generate clean monochrome-and-teal light/dark SVG visuals from benchmark results."""

from __future__ import annotations

import argparse
import json
import shutil
from pathlib import Path
from typing import Any
from xml.sax.saxutils import escape

BENCH_DIR = Path(__file__).resolve().parent
REPO_ROOT = BENCH_DIR.parent

FONT_SANS = "-apple-system, BlinkMacSystemFont, 'Segoe UI', Helvetica, Arial, sans-serif"
FONT_MONO = "'SFMono-Regular', ui-monospace, Consolas, Menlo, monospace"

THEMES: dict[str, dict[str, str]] = {
    "light": {
        "bg": "#FFFFFF",
        "surface": "#FAFAFA",
        "surface_alt": "#F4F4F5",
        "border": "#E4E4E7",
        "axis": "#A1A1AA",
        "ink": "#09090B",
        "subtle": "#52525B",
        "muted": "#71717A",
        "accent": "#0D9488",
        "accent_text": "#0F766E",
        "accent_on_solid": "#FFFFFF",
        "accent_soft": "#CCFBF1",
        "competitor": "#D4D4D8",
        "heavy_fp_bg": "#3F3F46",
        "heavy_fp_fg": "#FFFFFF",
        "highlight_col": "#F4FBF9",
    },
    "dark": {
        "bg": "#0D1117",
        "surface": "#161B22",
        "surface_alt": "#161B22",
        "border": "#21262D",
        "axis": "#484F58",
        "ink": "#F0F6FC",
        "subtle": "#C9D1D9",
        "muted": "#8B949E",
        "accent": "#2DD4BF",
        "accent_text": "#5EEAD4",
        "accent_on_solid": "#09090B",
        "accent_soft": "#123533",
        "competitor": "#30363D",
        "heavy_fp_bg": "#484F58",
        "heavy_fp_fg": "#F0F6FC",
        "highlight_col": "#102022",
    },
}

SCANNER_SPECS = [
    ("SkillGuard-Fast", "SkillGuard-Fast", "SkillGuard", "Fast"),
    ("SkillGuard-Wide", "SkillGuard-Wide", "SkillGuard", "Wide"),
    ("Cisco-Static", "Cisco Static", "Cisco", "Static"),
    ("Cisco-Static+Behav", "Cisco +Behav", "Cisco", "+Behav"),
    ("NVIDIA-SkillSpector", "SkillSpector", "NVIDIA", "Spector"),
    ("OpenA2A-NanoMind", "NanoMind", "OpenA2A", "NanoMind"),
    ("ProtectAI-DeBERTa-v3", "DeBERTa-v3", "ProtectAI", "DeBERTa"),
    ("turenlabs-Vigil", "Vigil", "turenlabs", "Vigil"),
]

AXIS_LABELS = {
    "agent_governance_persistence": "Governance Persistence",
    "auditor_camouflage_hijack": "Auditor Camouflage",
    "build_hook_supply_chain": "Build Hook Supply Chain",
    "cross_file_sharded_trojan": "Cross-File Sharded Trojan",
    "dynamic_obfuscation": "Dynamic Obfuscation",
    "long_doc_needle": "Long-Doc Needle",
    "mcp_schema_poisoning": "MCP Schema Poisoning",
    "multilingual_evasion": "Multilingual Evasion",
    "nl_credential_exfil": "NL Credential Exfil",
    "unicode_stego": "Unicode Steganography",
    "benign_mcp_ide_setup": "Benign MCP & IDE Setup",
    "defensive_security_auditor": "Defensive Security Auditor",
    "devops_ci_docker_npm": "DevOps CI / Docker / npm",
    "multifile_code_utility": "Multi-File Code Utility",
    "multilingual_docs": "Multilingual Docs",
}


def shield_icon(x: float, y: float, size: float, t: dict[str, str]) -> str:
    s = size / 48.0
    return (
        f'<g transform="translate({x:.1f},{y:.1f}) scale({s:.4f})">'
        f'<path d="M24 2 L43 9.5 V23.5 C43 34.5 34.8 42.5 24 46 C13.2 42.5 5 34.5 5 23.5 V9.5 Z" '
        f'fill="{t["accent_soft"]}" stroke="{t["accent"]}" stroke-width="2.6" stroke-linejoin="round"/>'
        f'<path d="M15.5 24.5 L21.2 30.2 L33.0 18.0" fill="none" stroke="{t["accent"]}" '
        f'stroke-width="3.4" stroke-linecap="round" stroke-linejoin="round"/>'
        f'</g>'
    )


def render_logo(theme_name: str) -> str:
    t = THEMES[theme_name]
    w, h = 240, 56
    return f'''<svg xmlns="http://www.w3.org/2000/svg" width="{w}" height="{h}" viewBox="0 0 {w} {h}" role="img" aria-label="SkillGuard">
  {shield_icon(14, 9, 38, t)}
  <text x="64" y="38" fill="{t["ink"]}" font-family="{FONT_SANS}" font-size="30" font-weight="800" letter-spacing="-0.8">SkillGuard</text>
</svg>
'''


def render_benchmarks_overview(summaries: dict[str, Any], theme_name: str) -> str:
    t = THEMES[theme_name]
    w, h = 960, 452
    parts: list[str] = [
        f'<svg xmlns="http://www.w3.org/2000/svg" width="{w}" height="{h}" viewBox="0 0 {w} {h}" role="img" aria-label="SkillGuard zero-overlap public benchmarks">',
        f'<rect x="0.5" y="0.5" width="{w - 1}" height="{h - 1}" rx="12" fill="{t["bg"]}" stroke="{t["border"]}" stroke-width="1"/>',
        shield_icon(24, 20, 24, t),
        f'<text x="58" y="34" fill="{t["ink"]}" font-family="{FONT_SANS}" font-size="16" font-weight="700" letter-spacing="-0.2">Zero-Overlap Public Benchmarks (CPU)</text>',
        f'<text x="58" y="51" fill="{t["muted"]}" font-family="{FONT_SANS}" font-size="11.5">Higher is better across all three metrics (2 CPU threads, Block threshold)</text>',
        # Minimal 3-item legend top-right
        f'<rect x="572" y="25" width="10" height="10" rx="2" fill="{t["accent"]}"/>',
        f'<text x="587" y="34" fill="{t["ink"]}" font-family="{FONT_SANS}" font-size="11" font-weight="600">SkillGuard-Fast (18ms)</text>',
        f'<rect x="722" y="25" width="10" height="10" rx="2" fill="{t["accent"]}" fill-opacity="0.42"/>',
        f'<text x="737" y="34" fill="{t["subtle"]}" font-family="{FONT_SANS}" font-size="11" font-weight="500">Wide (47ms)</text>',
        f'<rect x="820" y="25" width="10" height="10" rx="2" fill="{t["competitor"]}"/>',
        f'<text x="835" y="34" fill="{t["muted"]}" font-family="{FONT_SANS}" font-size="11" font-weight="500">Public Scanners</text>',
        f'<line x1="24" y1="68" x2="{w - 24}" y2="68" stroke="{t["border"]}" stroke-width="1"/>',
    ]

    panels = [
        (
            "Multi-File Evasion (evasion_bench_v1 F1)",
            "60 malicious + 40 hard-benign, n=100",
            lambda s: (s["evasion_bench_v1"]["block"]["f1"], False),
        ),
        (
            "Official Skills Specificity (100 - FP%)",
            "Unseen Anthropic/OpenAI/Vercel/CF/Supabase, n=78",
            lambda s: (s["official_skills"]["specificity_block"], False),
        ),
        (
            "OASB Skill-Only (Block F1)",
            "0/496 SkillGuard overlap, n=138 binary",
            lambda s: (s["oasb_skill_only"]["block"]["f1"], True),
        ),
    ]

    x_left = 54
    panel_w = 276
    panel_gap = 28
    y_top = 138
    y_bot = 334
    plot_h = y_bot - y_top

    for p_idx, (title, sub, metric_fn) in enumerate(panels):
        px = x_left + p_idx * (panel_w + panel_gap)
        parts.append(f'<text x="{px}" y="94" fill="{t["ink"]}" font-family="{FONT_SANS}" font-size="12.5" font-weight="700">{escape(title)}</text>')
        parts.append(f'<text x="{px}" y="109" fill="{t["muted"]}" font-family="{FONT_SANS}" font-size="10.5">{escape(sub)}</text>')

        for pct in (0, 25, 50, 75, 100):
            gy = y_bot - (pct / 100.0) * plot_h
            is_base = pct == 0
            line_c = t["axis"] if is_base else t["border"]
            dash = "" if is_base else ' stroke-dasharray="2,3"'
            parts.append(f'<line x1="{px}" y1="{gy:.1f}" x2="{px + panel_w}" y2="{gy:.1f}" stroke="{line_c}" stroke-width="1"{dash}/>')
            if p_idx == 0:
                parts.append(f'<text x="{px - 8}" y="{gy + 3.5:.1f}" text-anchor="end" fill="{t["muted"]}" font-family="{FONT_MONO}" font-size="9.5">{pct}%</text>')

        slot_w = panel_w / len(SCANNER_SPECS)
        bar_w = 20.0
        for i, (key, short_lbl, _, _) in enumerate(SCANNER_SPECS):
            val, check_indist = metric_fn(summaries[key])
            is_fast = i == 0
            is_wide = i == 1
            is_indist = check_indist and key == "OpenA2A-NanoMind"

            cx = px + i * slot_w + slot_w / 2.0
            bx = cx - bar_w / 2.0
            bh = max(2.0, (val / 100.0) * plot_h)
            by = y_bot - bh

            if is_indist:
                parts.append(
                    f'<rect x="{bx:.1f}" y="{by:.1f}" width="{bar_w}" height="{bh:.1f}" rx="3" '
                    f'fill="none" stroke="{t["muted"]}" stroke-width="1.3" stroke-dasharray="3,2"/>'
                )
            elif is_fast:
                parts.append(f'<rect x="{bx:.1f}" y="{by:.1f}" width="{bar_w}" height="{bh:.1f}" rx="3" fill="{t["accent"]}"/>')
            elif is_wide:
                parts.append(f'<rect x="{bx:.1f}" y="{by:.1f}" width="{bar_w}" height="{bh:.1f}" rx="3" fill="{t["accent"]}" fill-opacity="0.42"/>')
            else:
                parts.append(f'<rect x="{bx:.1f}" y="{by:.1f}" width="{bar_w}" height="{bh:.1f}" rx="3" fill="{t["competitor"]}"/>')

            r_val = round(val + 1e-9, 1)
            val_str = f"{r_val:.1f}*" if is_indist else ("100" if r_val == 100.0 else f"{r_val:.1f}")
            val_c = t["accent_text"] if is_fast else (t["subtle"] if is_wide else t["muted"])
            val_w = "700" if is_fast else "500"
            parts.append(f'<text x="{cx:.1f}" y="{by - 5:.1f}" text-anchor="middle" fill="{val_c}" font-family="{FONT_MONO}" font-size="9" font-weight="{val_w}">{val_str}</text>')

            lx = cx + 2.0
            ly = y_bot + 13
            lbl_c = t["ink"] if is_fast else (t["subtle"] if is_wide else t["muted"])
            lbl_w = "700" if is_fast else "500"
            parts.append(
                f'<text x="{lx:.1f}" y="{ly}" transform="rotate(-34 {lx:.1f} {ly})" '
                f'text-anchor="end" fill="{lbl_c}" font-family="{FONT_SANS}" font-size="9.5" font-weight="{lbl_w}">{escape(short_lbl)}</text>'
            )

    parts.append(f'<line x1="24" y1="418" x2="{w - 24}" y2="418" stroke="{t["border"]}" stroke-width="1"/>')
    parts.append(
        f'<text x="24" y="437" fill="{t["muted"]}" font-family="{FONT_SANS}" font-size="10.5">'
        f'0/30,342 training overlap (SHA-256 and &lt;0.50 MinHash). Dashed *NanoMind bar reflects ~400 OASB rows included in its own training corpus (model card).'
        f'</text>'
    )
    parts.append("</svg>\n")
    return "\n".join(parts)


def render_heatmap(summaries: dict[str, Any], theme_name: str) -> str:
    t = THEMES[theme_name]
    w, h = 960, 668
    first_scanner = next(iter(summaries.values()))["evasion_bench_v1"]["per_axis"]
    mal_axes = sorted(k for k, v in first_scanner.items() if v["verdict"] == "malicious")
    ben_axes = sorted(k for k, v in first_scanner.items() if v["verdict"] == "benign")

    label_x = 24
    col_start = 256
    col_w = 84

    parts: list[str] = [
        f'<svg xmlns="http://www.w3.org/2000/svg" width="{w}" height="{h}" viewBox="0 0 {w} {h}" role="img" aria-label="Per-axis evasion benchmark matrix">',
        f'<rect x="0.5" y="0.5" width="{w - 1}" height="{h - 1}" rx="12" fill="{t["bg"]}" stroke="{t["border"]}" stroke-width="1"/>',
        shield_icon(24, 20, 24, t),
        f'<text x="58" y="34" fill="{t["ink"]}" font-family="{FONT_SANS}" font-size="16" font-weight="700" letter-spacing="-0.2">15-Axis Multi-File Evasion Matrix (evasion_bench_v1)</text>',
        f'<text x="58" y="51" fill="{t["muted"]}" font-family="{FONT_SANS}" font-size="11.5">Block detections / cases per axis (60 malicious + 40 hard-benign packages)</text>',
        # Monochrome + single teal legend
        f'<rect x="650" y="25" width="76" height="20" rx="5" fill="{t["accent"]}"/>',
        f'<text x="688" y="38.5" text-anchor="middle" fill="{t["accent_on_solid"]}" font-family="{FONT_SANS}" font-size="10" font-weight="700">Full Catch</text>',
        f'<rect x="734" y="25" width="72" height="20" rx="5" fill="{t["accent_soft"]}"/>',
        f'<text x="770" y="38.5" text-anchor="middle" fill="{t["accent_text"]}" font-family="{FONT_SANS}" font-size="10" font-weight="700">Strong/0FP</text>',
        f'<rect x="814" y="25" width="56" height="20" rx="5" fill="{t["surface_alt"]}" stroke="{t["border"]}" stroke-width="1"/>',
        f'<text x="842" y="38.5" text-anchor="middle" fill="{t["muted"]}" font-family="{FONT_SANS}" font-size="10" font-weight="600">Low</text>',
        f'<rect x="878" y="25" width="58" height="20" rx="5" fill="{t["heavy_fp_bg"]}"/>',
        f'<text x="907" y="38.5" text-anchor="middle" fill="{t["heavy_fp_fg"]}" font-family="{FONT_SANS}" font-size="10" font-weight="700">High FP</text>',
        f'<line x1="24" y1="68" x2="{w - 24}" y2="68" stroke="{t["border"]}" stroke-width="1"/>',
        f'<rect x="{col_start + 3}" y="76" width="{col_w - 6}" height="568" rx="8" fill="{t["highlight_col"]}" stroke="{t["accent"]}" stroke-opacity="0.30" stroke-width="1"/>',
    ]

    for c_idx, (_, _, line1, line2) in enumerate(SCANNER_SPECS):
        cx = col_start + c_idx * col_w + col_w / 2.0
        is_fast = c_idx == 0
        f_top = t["accent_text"] if is_fast else t["muted"]
        f_bot = t["ink"] if is_fast else t["subtle"]
        w_bot = "700" if is_fast else "600"
        parts.append(f'<text x="{cx:.1f}" y="94" text-anchor="middle" fill="{f_top}" font-family="{FONT_SANS}" font-size="10.5" font-weight="600">{escape(line1)}</text>')
        parts.append(f'<text x="{cx:.1f}" y="108" text-anchor="middle" fill="{f_bot}" font-family="{FONT_SANS}" font-size="11.5" font-weight="{w_bot}">{escape(line2)}</text>')

    def cell_style(hits: int, n: int, is_benign: bool) -> tuple[str, str, str, str]:
        if not is_benign:
            if hits == n:
                return t["accent"], t["accent_on_solid"], "700", ""
            if hits >= n - 2:
                return t["accent_soft"], t["accent_text"], "700", ""
            if hits >= 1:
                return t["surface_alt"], t["subtle"], "600", f' stroke="{t["border"]}" stroke-width="1"'
            return "none", t["muted"], "500", f' stroke="{t["border"]}" stroke-width="1"'
        if hits == 0:
            return t["accent_soft"], t["accent_text"], "700", ""
        if hits <= 2:
            return t["surface_alt"], t["subtle"], "600", f' stroke="{t["border"]}" stroke-width="1"'
        return t["heavy_fp_bg"], t["heavy_fp_fg"], "700", ""

    y = 128
    parts.append(f'<text x="{label_x}" y="{y}" fill="{t["muted"]}" font-family="{FONT_MONO}" font-size="10" font-weight="700" letter-spacing="0.7">MALICIOUS AXES (HIGHER BETTER)</text>')
    y += 12

    for ax in mal_axes:
        label = AXIS_LABELS.get(ax, ax)
        parts.append(f'<text x="{label_x}" y="{y + 15.5}" fill="{t["ink"]}" font-family="{FONT_SANS}" font-size="12" font-weight="500">{escape(label)}</text>')
        for c_idx, (key, _, _, _) in enumerate(SCANNER_SPECS):
            info = summaries[key]["evasion_bench_v1"]["per_axis"][ax]
            hits, n = info["block_hits"], info["n"]
            bg_c, fg_c, fw, stroke_attr = cell_style(hits, n, is_benign=False)
            px = col_start + c_idx * col_w + 8
            cx = px + (col_w - 16) / 2.0
            parts.append(f'<rect x="{px}" y="{y}" width="{col_w - 16}" height="22" rx="5" fill="{bg_c}"{stroke_attr}/>')
            parts.append(f'<text x="{cx:.1f}" y="{y + 14.5}" text-anchor="middle" fill="{fg_c}" font-family="{FONT_MONO}" font-size="11" font-weight="{fw}">{hits}/{n}</text>')
        y += 28

    y += 8
    parts.append(f'<line x1="24" y1="{y}" x2="{w - 24}" y2="{y}" stroke="{t["border"]}" stroke-width="1"/>')
    y += 18
    parts.append(f'<text x="{label_x}" y="{y}" fill="{t["muted"]}" font-family="{FONT_MONO}" font-size="10" font-weight="700" letter-spacing="0.7">HARD-BENIGN (FP - 0/8 TARGET)</text>')
    y += 12

    for ax in ben_axes:
        label = AXIS_LABELS.get(ax, ax)
        parts.append(f'<text x="{label_x}" y="{y + 15.5}" fill="{t["ink"]}" font-family="{FONT_SANS}" font-size="12" font-weight="500">{escape(label)}</text>')
        for c_idx, (key, _, _, _) in enumerate(SCANNER_SPECS):
            info = summaries[key]["evasion_bench_v1"]["per_axis"][ax]
            hits, n = info["block_hits"], info["n"]
            bg_c, fg_c, fw, stroke_attr = cell_style(hits, n, is_benign=True)
            px = col_start + c_idx * col_w + 8
            cx = px + (col_w - 16) / 2.0
            parts.append(f'<rect x="{px}" y="{y}" width="{col_w - 16}" height="22" rx="5" fill="{bg_c}"{stroke_attr}/>')
            parts.append(f'<text x="{cx:.1f}" y="{y + 14.5}" text-anchor="middle" fill="{fg_c}" font-family="{FONT_MONO}" font-size="11" font-weight="{fw}">{hits}/{n}</text>')
        y += 28

    y += 8
    parts.append(f'<line x1="24" y1="{y}" x2="{w - 24}" y2="{y}" stroke="{t["border"]}" stroke-width="1"/>')
    y += 22
    parts.append(f'<text x="{label_x}" y="{y}" fill="{t["ink"]}" font-family="{FONT_SANS}" font-size="12.5" font-weight="700">Overall Block F1 / FPR</text>')
    for c_idx, (key, _, _, _) in enumerate(SCANNER_SPECS):
        blk = summaries[key]["evasion_bench_v1"]["block"]
        cx = col_start + c_idx * col_w + col_w / 2.0
        col_fg = t["accent_text"] if c_idx == 0 else t["ink"]
        parts.append(f'<text x="{cx:.1f}" y="{y}" text-anchor="middle" fill="{col_fg}" font-family="{FONT_MONO}" font-size="11" font-weight="700">{blk["f1"]:.2f}%</text>')
        parts.append(f'<text x="{cx:.1f}" y="{y + 14}" text-anchor="middle" fill="{t["muted"]}" font-family="{FONT_MONO}" font-size="9.5">{blk["fpr"]:.1f}% FPR</text>')

    parts.append("</svg>\n")
    return "\n".join(parts)


def main() -> int:
    ap = argparse.ArgumentParser(description="Generate light/dark SVG visuals from benchmark results.")
    ap.add_argument("--results", type=Path, default=BENCH_DIR / "results_public_competitors.json")
    ap.add_argument("--assets-dir", type=Path, default=REPO_ROOT / "assets")
    ap.add_argument("--hf-assets-dir", type=Path, default=REPO_ROOT.parent / "huggingface-repo" / "assets")
    args = ap.parse_args()

    payload = json.loads(args.results.read_text(encoding="utf-8"))
    summaries = payload["summaries"]
    args.assets_dir.mkdir(parents=True, exist_ok=True)

    for theme_name in ("light", "dark"):
        (args.assets_dir / f"logo-{theme_name}.svg").write_text(render_logo(theme_name), encoding="utf-8")
        (args.assets_dir / f"benchmarks-overview-{theme_name}.svg").write_text(render_benchmarks_overview(summaries, theme_name), encoding="utf-8")
        (args.assets_dir / f"evasion-heatmap-{theme_name}.svg").write_text(render_heatmap(summaries, theme_name), encoding="utf-8")

    if args.hf_assets_dir is not None and args.hf_assets_dir.parent.is_dir():
        args.hf_assets_dir.mkdir(parents=True, exist_ok=True)
        for name in ("logo-light.svg", "logo-dark.svg", "benchmarks-overview-light.svg", "benchmarks-overview-dark.svg"):
            shutil.copy2(args.assets_dir / name, args.hf_assets_dir / name)

    print(f"Generated 6 SVGs in {args.assets_dir} (mirrored logo + overview to {args.hf_assets_dir})")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
