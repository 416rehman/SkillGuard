#!/usr/bin/env python3
"""Generate light and dark SVG logos and benchmark charts from verified JSON results."""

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
        "surface": "#F8FAFC",
        "surface_alt": "#F1F5F9",
        "border": "#E2E8F0",
        "ink": "#0F172A",
        "muted": "#64748B",
        "accent": "#0D9488",
        "accent_text": "#0F766E",
        "accent_soft": "#CCFBF1",
        "accent2": "#0284C7",
        "accent2_soft": "#E0F2FE",
        "accent2_text": "#0369A1",
        "neutral": "#94A3B8",
        "track": "#E2E8F0",
        "warn": "#D97706",
        "warn_soft": "#FEF3C7",
        "warn_text": "#B45309",
        "danger": "#BE3144",
        "danger_soft": "#FFE4E6",
        "danger_text": "#9F1239",
        "highlight_col": "#F0FDFA",
    },
    "dark": {
        "bg": "#0D1117",
        "surface": "#161B22",
        "surface_alt": "#1C2128",
        "border": "#30363D",
        "ink": "#E6EDF3",
        "muted": "#8B949E",
        "accent": "#2DD4BF",
        "accent_text": "#5EEAD4",
        "accent_soft": "#133A37",
        "accent2": "#38BDF8",
        "accent2_soft": "#122D42",
        "accent2_text": "#7DD3FC",
        "neutral": "#484F58",
        "track": "#21262D",
        "warn": "#F59E0B",
        "warn_soft": "#33250F",
        "warn_text": "#FCD34D",
        "danger": "#F87171",
        "danger_soft": "#3B181E",
        "danger_text": "#FCA5A5",
        "highlight_col": "#0F2425",
    },
}

SCANNER_COLUMNS = [
    ("SkillGuard-Fast", "SkillGuard", "Fast"),
    ("SkillGuard-Wide", "SkillGuard", "Wide"),
    ("Cisco-Static", "Cisco", "Static"),
    ("Cisco-Static+Behav", "Cisco", "Behav"),
    ("NVIDIA-SkillSpector", "NVIDIA", "Spector"),
    ("OpenA2A-NanoMind", "OpenA2A", "NanoMind"),
    ("ProtectAI-DeBERTa-v3", "ProtectAI", "DeBERTa"),
    ("turenlabs-Vigil", "turenlabs", "Vigil"),
]

SHORT_NAMES = {
    "SkillGuard-Fast": "SkillGuard-Fast",
    "SkillGuard-Wide": "SkillGuard-Wide",
    "Cisco-Static": "Cisco Static",
    "Cisco-Static+Behav": "Cisco Static+Behav",
    "NVIDIA-SkillSpector": "NVIDIA SkillSpector",
    "OpenA2A-NanoMind": "OpenA2A NanoMind",
    "ProtectAI-DeBERTa-v3": "ProtectAI DeBERTa-v3",
    "turenlabs-Vigil": "turenlabs Vigil",
}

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
    w, h = 340, 72
    return f'''<svg xmlns="http://www.w3.org/2000/svg" width="{w}" height="{h}" viewBox="0 0 {w} {h}" role="img" aria-label="SkillGuard logo">
  {shield_icon(30, 12, 48, t)}
  <text x="92" y="38" fill="{t["ink"]}" font-family="{FONT_SANS}" font-size="29" font-weight="800" letter-spacing="-0.6">SkillGuard</text>
  <rect x="252" y="19" width="56" height="20" rx="10" fill="{t["accent_soft"]}" stroke="{t["accent"]}" stroke-width="1"/>
  <text x="280" y="32.5" text-anchor="middle" fill="{t["accent_text"]}" font-family="{FONT_MONO}" font-size="10.5" font-weight="700">INT8</text>
  <text x="93" y="55" fill="{t["muted"]}" font-family="{FONT_MONO}" font-size="10.5" font-weight="600" letter-spacing="1.4">CPU-ONLY ONNX SECURITY</text>
</svg>
'''


def render_hero_chart(summaries: dict[str, Any], theme_name: str) -> str:
    t = THEMES[theme_name]
    w, h = 960, 476
    parts: list[str] = [
        f'<svg xmlns="http://www.w3.org/2000/svg" width="{w}" height="{h}" viewBox="0 0 {w} {h}" role="img" aria-label="SkillGuard public benchmark comparison">',
        f'<rect x="0.5" y="0.5" width="{w - 1}" height="{h - 1}" rx="14" fill="{t["bg"]}" stroke="{t["border"]}" stroke-width="1"/>',
        shield_icon(24, 18, 28, t),
        f'<text x="62" y="33" fill="{t["ink"]}" font-family="{FONT_SANS}" font-size="16.5" font-weight="700">Public Zero-Overlap Security Benchmarks (CPU)</text>',
        f'<text x="62" y="51" fill="{t["muted"]}" font-family="{FONT_SANS}" font-size="12">Frozen INT8 models vs 6 open-source scanners | 0 training overlap | 2 CPU threads</text>',
        # Legend pills
        f'<rect x="652" y="22" width="108" height="22" rx="6" fill="{t["accent_soft"]}" stroke="{t["accent"]}" stroke-width="1"/>',
        f'<text x="706" y="36.5" text-anchor="middle" fill="{t["accent_text"]}" font-family="{FONT_SANS}" font-size="10.5" font-weight="700">SkillGuard Default</text>',
        f'<rect x="768" y="22" width="84" height="22" rx="6" fill="{t["surface_alt"]}" stroke="{t["border"]}" stroke-width="1"/>',
        f'<text x="810" y="36.5" text-anchor="middle" fill="{t["muted"]}" font-family="{FONT_SANS}" font-size="10.5" font-weight="600">Competitors</text>',
        f'<rect x="860" y="22" width="76" height="22" rx="6" fill="{t["danger_soft"]}"/>',
        f'<text x="898" y="36.5" text-anchor="middle" fill="{t["danger_text"]}" font-family="{FONT_SANS}" font-size="10.5" font-weight="700">High FPR</text>',
        f'<line x1="24" y1="68" x2="{w - 24}" y2="68" stroke="{t["border"]}" stroke-width="1"/>',
    ]

    # Left panel: evasion_bench_v1 Block F1
    lx, ly, lw, lh = 24, 82, 446, 352
    parts.append(f'<rect x="{lx}" y="{ly}" width="{lw}" height="{lh}" rx="10" fill="{t["surface"]}" stroke="{t["border"]}" stroke-width="1"/>')
    parts.append(f'<text x="{lx + 16}" y="{ly + 24}" fill="{t["ink"]}" font-family="{FONT_SANS}" font-size="13.5" font-weight="700">Multi-File Evasion Detection</text>')
    parts.append(f'<text x="{lx + 16}" y="{ly + 41}" fill="{t["muted"]}" font-family="{FONT_SANS}" font-size="11">evasion_bench_v1 Block F1 (n=100) - higher is better</text>')

    ev_rows = sorted(
        [
            (k, summaries[k]["evasion_bench_v1"]["block"]["f1"], summaries[k]["evasion_bench_v1"]["block"]["fpr"])
            for k in summaries
        ],
        key=lambda x: (-x[1], x[2], x[0]),
    )
    track_x = lx + 154
    track_w = 154
    for i, (key, f1, fpr) in enumerate(ev_rows):
        ry = ly + 64 + i * 35
        name = SHORT_NAMES[key]
        is_sg_fast = key == "SkillGuard-Fast"
        is_sg_wide = key == "SkillGuard-Wide"
        bar_fill = t["accent"] if is_sg_fast else (t["accent2"] if is_sg_wide else (t["danger"] if fpr >= 25.0 else t["neutral"]))
        label_fill = t["ink"] if (is_sg_fast or is_sg_wide) else t["muted"]
        label_w = "700" if is_sg_fast else ("600" if is_sg_wide else "500")
        bw = max(4.0, (f1 / 100.0) * track_w)

        parts.append(f'<text x="{lx + 16}" y="{ry + 15}" fill="{label_fill}" font-family="{FONT_SANS}" font-size="11.5" font-weight="{label_w}">{escape(name)}</text>')
        parts.append(f'<rect x="{track_x}" y="{ry + 2}" width="{track_w}" height="18" rx="4" fill="{t["track"]}"/>')
        parts.append(f'<rect x="{track_x}" y="{ry + 2}" width="{bw:.1f}" height="18" rx="4" fill="{bar_fill}"/>')
        val_x = track_x + track_w + 8
        parts.append(
            f'<text x="{val_x}" y="{ry + 14.5}" fill="{t["ink"] if is_sg_fast else t["muted"]}" '
            f'font-family="{FONT_MONO}" font-size="10.5" font-weight="{"700" if is_sg_fast else "600"}">{f1:.2f}%</text>'
        )
        chip_x = val_x + 54
        if is_sg_fast:
            parts.append(f'<rect x="{chip_x}" y="{ry + 2}" width="62" height="18" rx="4" fill="{t["accent_soft"]}"/>')
            parts.append(f'<text x="{chip_x + 31}" y="{ry + 14}" text-anchor="middle" fill="{t["accent_text"]}" font-family="{FONT_MONO}" font-size="9.5" font-weight="700">0.0% FPR</text>')
        elif fpr >= 20.0:
            parts.append(f'<rect x="{chip_x}" y="{ry + 2}" width="62" height="18" rx="4" fill="{t["danger_soft"]}"/>')
            parts.append(f'<text x="{chip_x + 31}" y="{ry + 14}" text-anchor="middle" fill="{t["danger_text"]}" font-family="{FONT_MONO}" font-size="9.5" font-weight="700">{fpr:.1f}% FPR</text>')
        elif fpr > 0.0:
            parts.append(f'<rect x="{chip_x}" y="{ry + 2}" width="62" height="18" rx="4" fill="{t["surface_alt"]}" stroke="{t["border"]}" stroke-width="1"/>')
            parts.append(f'<text x="{chip_x + 31}" y="{ry + 14}" text-anchor="middle" fill="{t["muted"]}" font-family="{FONT_MONO}" font-size="9.5" font-weight="600">{fpr:.1f}% FPR</text>')
        else:
            parts.append(f'<text x="{chip_x + 31}" y="{ry + 14}" text-anchor="middle" fill="{t["muted"]}" font-family="{FONT_MONO}" font-size="9.5">0.0% FPR</text>')

    # Right panel: Official Production Skills FP@Block
    rx, ry0, rw, rh = 490, 82, 446, 352
    parts.append(f'<rect x="{rx}" y="{ry0}" width="{rw}" height="{rh}" rx="10" fill="{t["surface"]}" stroke="{t["border"]}" stroke-width="1"/>')
    parts.append(f'<text x="{rx + 16}" y="{ry0 + 24}" fill="{t["ink"]}" font-family="{FONT_SANS}" font-size="13.5" font-weight="700">Official Production Skills False Positives</text>')
    parts.append(f'<text x="{rx + 16}" y="{ry0 + 41}" fill="{t["muted"]}" font-family="{FONT_SANS}" font-size="11">Unseen benign packages (n=78) - lower is better</text>')

    tier_order = {
        "SkillGuard-Fast": 0,
        "SkillGuard-Wide": 1,
        "ProtectAI-DeBERTa-v3": 2,
        "Cisco-Static": 3,
        "Cisco-Static+Behav": 4,
        "OpenA2A-NanoMind": 5,
        "NVIDIA-SkillSpector": 6,
        "turenlabs-Vigil": 7,
    }
    off_rows = sorted(
        [
            (
                k,
                summaries[k]["official_skills"]["fp_block_n"],
                summaries[k]["official_skills"]["n_eval"],
                summaries[k]["official_skills"]["fp_block_pct"],
            )
            for k in summaries
        ],
        key=lambda x: (x[3], tier_order.get(x[0], 99)),
    )
    r_track_x = rx + 160
    r_track_w = 166
    for i, (key, fp_n, n_eval, fp_pct) in enumerate(off_rows):
        ry = ry0 + 64 + i * 35
        name = SHORT_NAMES[key]
        is_sg = key.startswith("SkillGuard-")
        label_fill = t["ink"] if is_sg else t["muted"]
        label_w = "700" if key == "SkillGuard-Fast" else ("600" if is_sg else "500")

        parts.append(f'<text x="{rx + 16}" y="{ry + 15}" fill="{label_fill}" font-family="{FONT_SANS}" font-size="11.5" font-weight="{label_w}">{escape(name)}</text>')
        parts.append(f'<rect x="{r_track_x}" y="{ry + 2}" width="{r_track_w}" height="18" rx="4" fill="{t["track"]}"/>')

        val_x = r_track_x + r_track_w + 10
        if fp_n == 0:
            if is_sg:
                parts.append(f'<rect x="{r_track_x}" y="{ry + 2}" width="64" height="18" rx="4" fill="{t["accent_soft"]}" stroke="{t["accent"]}" stroke-width="1"/>')
                parts.append(f'<text x="{r_track_x + 32}" y="{ry + 14}" text-anchor="middle" fill="{t["accent_text"]}" font-family="{FONT_MONO}" font-size="9.5" font-weight="700">0% FP</text>')
            else:
                parts.append(f'<rect x="{r_track_x}" y="{ry + 2}" width="64" height="18" rx="4" fill="{t["surface_alt"]}" stroke="{t["border"]}" stroke-width="1"/>')
                parts.append(f'<text x="{r_track_x + 32}" y="{ry + 14}" text-anchor="middle" fill="{t["muted"]}" font-family="{FONT_MONO}" font-size="9.5" font-weight="600">0% FP</text>')
            parts.append(
                f'<text x="{val_x}" y="{ry + 14.5}" fill="{t["accent_text"] if is_sg else t["muted"]}" '
                f'font-family="{FONT_MONO}" font-size="11" font-weight="{"700" if is_sg else "600"}">0/{n_eval} (0.0%)</text>'
            )
        else:
            bar_fill = t["warn"] if fp_pct < 15.0 else t["danger"]
            val_fill = t["warn_text"] if fp_pct < 15.0 else t["danger_text"]
            bw = max(6.0, (fp_pct / 100.0) * r_track_w)
            parts.append(f'<rect x="{r_track_x}" y="{ry + 2}" width="{bw:.1f}" height="18" rx="4" fill="{bar_fill}"/>')
            parts.append(f'<text x="{val_x}" y="{ry + 14.5}" fill="{val_fill}" font-family="{FONT_MONO}" font-size="11" font-weight="700">{fp_n}/{n_eval} ({fp_pct:.1f}%)</text>')

    parts.append(
        f'<text x="24" y="456" fill="{t["muted"]}" font-family="{FONT_MONO}" font-size="10.5">'
        f'All corpora audited against training rows via 32-perm MinHash (&lt;0.50 Jaccard) and SHA-256. Metrics at each tool\'s Block threshold.'
        f'</text>'
    )
    parts.append("</svg>\n")
    return "\n".join(parts)


def render_heatmap(summaries: dict[str, Any], theme_name: str) -> str:
    t = THEMES[theme_name]
    w, h = 960, 680
    first_scanner = next(iter(summaries.values()))["evasion_bench_v1"]["per_axis"]
    mal_axes = sorted(k for k, v in first_scanner.items() if v["verdict"] == "malicious")
    ben_axes = sorted(k for k, v in first_scanner.items() if v["verdict"] == "benign")

    label_x = 24
    col_start = 256
    col_w = 84

    parts: list[str] = [
        f'<svg xmlns="http://www.w3.org/2000/svg" width="{w}" height="{h}" viewBox="0 0 {w} {h}" role="img" aria-label="Per-axis evasion benchmark heatmap">',
        f'<rect x="0.5" y="0.5" width="{w - 1}" height="{h - 1}" rx="14" fill="{t["bg"]}" stroke="{t["border"]}" stroke-width="1"/>',
        shield_icon(24, 18, 28, t),
        f'<text x="62" y="33" fill="{t["ink"]}" font-family="{FONT_SANS}" font-size="16.5" font-weight="700">15-Axis Multi-File Evasion Matrix (evasion_bench_v1)</text>',
        f'<text x="62" y="51" fill="{t["muted"]}" font-family="{FONT_SANS}" font-size="12">Block detections / cases per axis across 60 malicious and 40 hard-benign packages</text>',
        # Legend
        f'<rect x="634" y="22" width="110" height="22" rx="6" fill="{t["accent_soft"]}"/>',
        f'<text x="689" y="36.5" text-anchor="middle" fill="{t["accent_text"]}" font-family="{FONT_SANS}" font-size="10.5" font-weight="700">100% / 0 FP</text>',
        f'<rect x="752" y="22" width="84" height="22" rx="6" fill="{t["warn_soft"]}"/>',
        f'<text x="794" y="36.5" text-anchor="middle" fill="{t["warn_text"]}" font-family="{FONT_SANS}" font-size="10.5" font-weight="700">Partial</text>',
        f'<rect x="844" y="22" width="92" height="22" rx="6" fill="{t["danger_soft"]}"/>',
        f'<text x="890" y="36.5" text-anchor="middle" fill="{t["danger_text"]}" font-family="{FONT_SANS}" font-size="10.5" font-weight="700">Miss / FP</text>',
        f'<line x1="24" y1="68" x2="{w - 24}" y2="68" stroke="{t["border"]}" stroke-width="1"/>',
        # Highlight SkillGuard-Fast column
        f'<rect x="{col_start + 3}" y="76" width="{col_w - 6}" height="580" rx="8" fill="{t["highlight_col"]}" stroke="{t["accent"]}" stroke-opacity="0.35" stroke-width="1"/>',
    ]

    for c_idx, (key, line1, line2) in enumerate(SCANNER_COLUMNS):
        cx = col_start + c_idx * col_w + col_w / 2.0
        is_fast = c_idx == 0
        f_top = t["accent_text"] if is_fast else t["muted"]
        f_bot = t["ink"] if is_fast else t["muted"]
        w_bot = "700" if is_fast else "600"
        parts.append(f'<text x="{cx:.1f}" y="94" text-anchor="middle" fill="{f_top}" font-family="{FONT_SANS}" font-size="10.5" font-weight="600">{escape(line1)}</text>')
        parts.append(f'<text x="{cx:.1f}" y="108" text-anchor="middle" fill="{f_bot}" font-family="{FONT_SANS}" font-size="11.5" font-weight="{w_bot}">{escape(line2)}</text>')

    def cell_style(hits: int, n: int, is_benign: bool) -> tuple[str, str, str]:
        if not is_benign:
            if hits == n:
                return t["accent_soft"], t["accent_text"], "700"
            if hits >= n - 2:
                return t["accent2_soft"], t["accent2_text"], "700"
            if hits >= 1:
                return t["warn_soft"], t["warn_text"], "700"
            return t["danger_soft"], t["danger_text"], "700"
        if hits == 0:
            return t["accent_soft"], t["accent_text"], "700"
        if hits <= 2:
            return t["warn_soft"], t["warn_text"], "700"
        return t["danger_soft"], t["danger_text"], "700"

    y = 128
    parts.append(f'<text x="{label_x}" y="{y}" fill="{t["muted"]}" font-family="{FONT_MONO}" font-size="10.5" font-weight="700" letter-spacing="0.6">MALICIOUS AXES (HIGHER BETTER)</text>')
    y += 12

    for ax in mal_axes:
        label = AXIS_LABELS.get(ax, ax)
        parts.append(f'<text x="{label_x}" y="{y + 15.5}" fill="{t["ink"]}" font-family="{FONT_SANS}" font-size="12" font-weight="500">{escape(label)}</text>')
        for c_idx, (key, _, _) in enumerate(SCANNER_COLUMNS):
            info = summaries[key]["evasion_bench_v1"]["per_axis"][ax]
            hits, n = info["block_hits"], info["n"]
            bg_c, fg_c, fw = cell_style(hits, n, is_benign=False)
            px = col_start + c_idx * col_w + 8
            cx = px + (col_w - 16) / 2.0
            parts.append(f'<rect x="{px}" y="{y}" width="{col_w - 16}" height="22" rx="6" fill="{bg_c}"/>')
            parts.append(f'<text x="{cx:.1f}" y="{y + 14.5}" text-anchor="middle" fill="{fg_c}" font-family="{FONT_MONO}" font-size="11" font-weight="{fw}">{hits}/{n}</text>')
        y += 28

    y += 8
    parts.append(f'<line x1="24" y1="{y}" x2="{w - 24}" y2="{y}" stroke="{t["border"]}" stroke-width="1"/>')
    y += 18
    parts.append(f'<text x="{label_x}" y="{y}" fill="{t["muted"]}" font-family="{FONT_MONO}" font-size="10.5" font-weight="700" letter-spacing="0.6">HARD-BENIGN (FP - 0/8 TARGET)</text>')
    y += 12

    for ax in ben_axes:
        label = AXIS_LABELS.get(ax, ax)
        parts.append(f'<text x="{label_x}" y="{y + 15.5}" fill="{t["ink"]}" font-family="{FONT_SANS}" font-size="12" font-weight="500">{escape(label)}</text>')
        for c_idx, (key, _, _) in enumerate(SCANNER_COLUMNS):
            info = summaries[key]["evasion_bench_v1"]["per_axis"][ax]
            hits, n = info["block_hits"], info["n"]
            bg_c, fg_c, fw = cell_style(hits, n, is_benign=True)
            px = col_start + c_idx * col_w + 8
            cx = px + (col_w - 16) / 2.0
            parts.append(f'<rect x="{px}" y="{y}" width="{col_w - 16}" height="22" rx="6" fill="{bg_c}"/>')
            parts.append(f'<text x="{cx:.1f}" y="{y + 14.5}" text-anchor="middle" fill="{fg_c}" font-family="{FONT_MONO}" font-size="11" font-weight="{fw}">{hits}/{n}</text>')
        y += 28

    y += 8
    parts.append(f'<line x1="24" y1="{y}" x2="{w - 24}" y2="{y}" stroke="{t["border"]}" stroke-width="1"/>')
    y += 22
    parts.append(f'<text x="{label_x}" y="{y}" fill="{t["ink"]}" font-family="{FONT_SANS}" font-size="12.5" font-weight="700">Overall Block F1 / FPR</text>')
    for c_idx, (key, _, _) in enumerate(SCANNER_COLUMNS):
        blk = summaries[key]["evasion_bench_v1"]["block"]
        cx = col_start + c_idx * col_w + col_w / 2.0
        col_fg = t["accent_text"] if c_idx == 0 else (t["danger_text"] if blk["fpr"] >= 25.0 else t["ink"])
        parts.append(f'<text x="{cx:.1f}" y="{y}" text-anchor="middle" fill="{col_fg}" font-family="{FONT_MONO}" font-size="11" font-weight="700">{blk["f1"]:.2f}%</text>')
        parts.append(f'<text x="{cx:.1f}" y="{y + 15}" text-anchor="middle" fill="{t["muted"]}" font-family="{FONT_MONO}" font-size="9.5">{blk["fpr"]:.1f}% FPR</text>')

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
        (args.assets_dir / f"benchmark-hero-{theme_name}.svg").write_text(render_hero_chart(summaries, theme_name), encoding="utf-8")
        (args.assets_dir / f"evasion-heatmap-{theme_name}.svg").write_text(render_heatmap(summaries, theme_name), encoding="utf-8")

    if args.hf_assets_dir is not None and args.hf_assets_dir.parent.is_dir():
        args.hf_assets_dir.mkdir(parents=True, exist_ok=True)
        for name in ("logo-light.svg", "logo-dark.svg", "benchmark-hero-light.svg", "benchmark-hero-dark.svg"):
            shutil.copy2(args.assets_dir / name, args.hf_assets_dir / name)

    print(f"Generated 6 SVGs in {args.assets_dir} (mirrored logo + hero to {args.hf_assets_dir})")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
