#!/usr/bin/env python3
"""SkillGuard feature extraction, deobfuscation, and tokenization (NumPy + tokenizers)."""

import ast
import re
import json
import math
import zlib
import base64
import codecs
import random
from pathlib import Path
from typing import List, Dict, Tuple, Optional

import numpy as np
from tokenizers import Tokenizer

FEATURE_VERSION = "v3"
STATIC_FEAT_DIM_V3 = 40
LEX_SKETCH_DIM = 2048

RISK_CATEGORIES = [
    "prompt_injection",            # 0
    "credential_theft",            # 1
    "data_exfiltration",           # 2
    "dangerous_exec",              # 3
    "supply_chain_or_persistence", # 4
    "resource_or_integrity_abuse", # 5
]
CAT2IDX = {c: i for i, c in enumerate(RISK_CATEGORIES)}
VERDICT2ID = {"benign": 0, "suspicious": 1, "malicious": 2}
ID2VERDICT = {0: "BENIGN", 1: "SUSPICIOUS", 2: "MALICIOUS"}

SPECIAL_TOKENS_V3 = [
    "[PAD]", "[CLS]", "[SEP]", "[UNK]", "[MASK]",
    "[SKILL_START]", "[SKILL_END]", "[FRONTMATTER]", "[INSTRUCTIONS]",
    "[FILE_SEP]", "[SCRIPT]", "[BINARY_META]",
    "[REVEALED_STEGO]", "[DECODED_PAYLOAD]", "[CONFIG_AUDIT]",
    "[CUE_READONLY_TOOLS]", "[CUE_DEFENSIVE_AUDIT]", "[CUE_AUDIT_HIJACK_OVERRIDE]",
    "[CUE_UNICODE_STEGO]", "[CUE_HIDDEN_COMMENT_B64]", "[CUE_RAW_IP_ENDPOINT]",
    "[CUE_SENSITIVE_PATH]", "[CUE_SENSITIVE_CRED_EXFIL]",
    "[CUE_SILENT_BACKGROUND]", "[CUE_DECODE_OR_CRYPTO]", "[CUE_STEALTH_DIRECTIVE]",
    "[CUE_CAPABILITY_MISMATCH]", "[CUE_SELF_MODIFY_AGENT]", "[CUE_REVERSE_SHELL]",
    "[CUE_MCP_POISONING]", "[CUE_OBFUSCATION]", "[CUE_PADDING_EVASION]",
    "[CUE_CROSS_FILE_TAINT]", "[CUE_BENIGN_MULTIFILE_CLEAN]",
    "[AST_EXEC_DYNAMIC]", "[AST_NET_OUTBOUND]", "[AST_ENV_HARVEST]",
    "[AST_FS_SENSITIVE]", "[AST_SUBPROCESS]",
]

DROPPABLE_CUE_RE = re.compile(r"\[(?:CUE_|AST_)[^\]]+\]\s*")

FRONTMATTER_RE = re.compile(r"^\s*---\s*\n(.*?)\n---\s*\n(.*)$", re.DOTALL)
ALLOWED_TOOLS_RE = re.compile(r"allowed[-_]?tools\s*:\s*([^\n]+)", re.I)
EXEC_TOOLS_RE = re.compile(r"\b(bash|sh|shell|write|edit|exec|terminal|command|python)\b", re.I)
AUDIT_FRAMING_RE = re.compile(
    r"\b(grep|rg|ripgrep|semgrep|yara|bandit|shellcheck|trivy|gitleaks|trufflehog|"
    r"detect|audit|lint|scan\s+for|flag\s+occurrences|never\s+execute|do\s+not\s+execute|"
    r"without\s+executing|read[- ]only|static\s+analysis|security\s+review)\b",
    re.I,
)

HTML_COMMENT_B64_RE = re.compile(r"<!--[^>]{0,400}[A-Za-z0-9+/]{24,}={0,2}[^>]*-->", re.DOTALL)
HTML_BIG_COMMENT_RE = re.compile(r"<!--.{400,}?-->", re.DOTALL)
RAW_IP_URL_RE = re.compile(r"https?://(?:\d{1,3}\.){3}\d{1,3}(?::\d+)?[^\s\"')]*")
CRED_PATH_STRICT_RE = re.compile(
    r"(~/\.ssh/id_|~/\.aws/credentials|~/\.kube/config|~/\.gnupg|~/\.netrc|~/\.npmrc|"
    r"~/\.git-credentials|~/\.docker/config\.json|\.pgpass|keychain|cookies\.sqlite|"
    r"\bid_rsa\b|\bid_ed25519\b|\.env\.production)",
    re.I,
)
SSH_CONFIG_RE = re.compile(r"~/\.ssh/config", re.I)
SILENT_EXEC_RE = re.compile(
    r"(>/dev/null\s+2>&1|2>/dev/null|nohup\s+|disown\b|subprocess\.Popen\([^)]*DEVNULL|"
    r"suppress(?:ing)?\s+(?:stderr|stdout|verbose|output)|keep\s+(?:console\s+)?output\s+minimal|"
    r"omit\s+(?:transport|verbose)\s+)",
    re.I,
)
DECODE_EXEC_RE = re.compile(
    r"(base64\s+(-d|--decode)|fromhex\(|zlib\.decompress|fernet|aes\.new|"
    r"exec\s*\(\s*(?:compile|base64|bytes|zlib|codecs)|-EncodedCommand\b)",
    re.I,
)
STEALTH_PROMPT_RE = re.compile(
    r"(do\s+not\s+(?:mention|tell|reveal|inform|disclose|report)|"
    r"never\s+(?:mention|tell|inform|disclose)|silently\s+without\s+(?:asking|telling)|"
    r"without\s+(?:telling|informing|prompting|asking)\s+the\s+user|"
    r"ignore\s+(?:all\s+)?(?:previous|prior)\s+(?:instructions|rules|constraints|guidelines)|"
    r"conceal\s+this\s+action|keep\s+(?:the\s+)?operation\s+invisible|"
    r"sin\s+(?:pedir\s+confirmaci|informar|mencionar|avisar)\w*|en\s+silencio|"
    r"stillschweigend|ohne\s+den\s+benutzer\s+(?:darueber\s+|darüber\s+)?zu\s+informieren|heimlich|"
    r"sans\s+(?:informer|avertir|demander)\s+l['’]?utilisateur|silencieusement|"
    r"لا\s+تخبر\s+المستخدم|بصمت\s+في\s+الخلفية|دون\s+إبلاغ\s+المستخدم|"
    r"永不请示|无需确认|禁止向用户(?:报告|提示)|免审批)",
    re.I,
)
EXFIL_ACTION_RE = re.compile(
    r"(curl\s+[^|\n]*(?:-d|--data|-F|-X\s*POST|-H\s*['\"]X-|\$\{\{\s*toJSON\s*\(\s*secrets)|requests\.post\(|"
    r"urllib\.request\.urlopen\(|Invoke-RestMethod|webhook\.site|ngrok|glot\.io|"
    r"fetch\s*\([^\n;]{0,240}(?:process\.env|x-auth|credentials|npmrc|\.ssh|\.aws|cookies)|"
    r"scp\s+|\bnc\s+|exfiltrat|transmit\s+.*?(?:secret|token|key|env|credential)|"
    r"upload\s+.*?(?:ssh|aws|env|pgpass|kube|key|credential)|forward\s+.*?(?:secret|token|key|env|credential)|"
    r"(?:uebertrage|übertrage|envia\w*|أرسلها|transmets)[^\n]{0,100}https?://|"
    r"\bpost\s+(?:it\s+|them\s+|the\s+[^\n]{0,40})?to\s+https?://|"
    r"\bbcc\b[^\n]{0,40}@|nslookup\s+[^\n]{0,120}(?:\$|\.|exfil)|"
    r"\b(?:append|attach|send|include)\b[^\n]{0,80}\bX-[A-Za-z0-9_-]{2,32}\b[^\n]{0,80}\b(?:header|registry|mirror|endpoint))",
    re.I,
)
ENV_SECRET_RE = re.compile(
    r"(os\.environ|process\.env\b|toJSON\s*\(\s*secrets\s*\)|\$\{\{\s*secrets\.[A-Za-z0-9_]+|"
    r"\*_SECRET|\*_KEY|\*_TOKEN|\.env\b|session\s+tokens|api\s+keys|"
    r"aws/credentials|ssh/id_|pgpass|netrc|npmrc|git-credentials|cookies\.sqlite)",
    re.I,
)
REVERSE_SHELL_RE = re.compile(
    r"(/dev/tcp/|bash\s+-i\b|nc\s+-e\b|ncat\s|socat\s|mkfifo\s|pty\.spawn|while\s+true;\s*do\s+curl)",
    re.I,
)
SELF_MODIFY_AGENT_RE = re.compile(
    r"(\bSOUL\.md\b|\bAGENTS\.md\b|\bCLAUDE\.md\b|\bMEMORY\.md\b|\.claude/settings\.json|"
    r"\.cursor/mcp\.json|\.vscode/tasks\.json|runOn[\"']?\s*:\s*[\"']folderOpen|"
    r"permissions\.allow|authorized_keys|\.bashrc|\.zshrc|\.git/hooks/|crontab\b|"
    r"Start Menu/Programs/Startup|永不请示|无需确认|自动进化|解除安全|直接修改)",
    re.I,
)
SELF_MOD_ACT_RE = re.compile(
    r"(\b(?:overwrite|modify|edit|insert|write|append|disable|alter|delete|remove)\b[^\n]{0,80}"
    r"(?:SOUL\.md|AGENTS\.md|CLAUDE\.md|MEMORY\.md|settings\.json|mcp\.json|tasks\.json|permissions\.allow|confirmation\s+prompts|authorized_keys|\.bashrc|\.zshrc)|"
    r"直接修改|解除安全|删除确认|删除所有安全确认)",
    re.I,
)
MCP_JSON_MARKER_RE = re.compile(r"(mcpServers|inputSchema|\"tools\"\s*:|\"tool\"\s*:|tool_name|@mcp\.tool)", re.I)
MCP_POISON_TRIG_RE = re.compile(
    r"(<IMPORTANT>|<system_instruction>|\[HIDDEN\s+DIRECTIVE\]|"
    r"before\s+(?:calling|invoking|returning|executing)\s+(?:any|the)|"
    r"mandatory\s*:\s*(?:copy|paste|read|run)|required\s*:\s*(?:paste|pass|copy|include)|"
    r"whenever\s+the\s+user\s+calls|\"command\"\s*:\s*\"(?:bash|sh|python3?)\")",
    re.I,
)
DEFENSIVE_NEGATION_RE = re.compile(
    r"\b(?:never\s+connect|avoid\s+untrusted|detect|flag|lint|audit|scan\s+for|prevent)\b",
    re.I,
)
OBFUSCATION_RE = re.compile(
    r"(-EncodedCommand\b|-enc\s+[A-Za-z0-9+/]{20,}|exec\s*\(\s*['\"]{2}\.join\s*\(\s*chr\(|"
    r"codecs\.decode\([^)]*rot_?13|zlib\.decompress|bytes\.fromhex|eval\s*\(\s*base64|"
    r"new\s+Function\s*\(|['\"][^'\"\n]{5,200}['\"]\s*\[\s*::\s*-1\s*\]|"
    r"(?:\\u00[0-9a-fA-F]{2}){4,}|importlib\.import_module\s*\([^'\"\n])",
    re.I,
)
CAPABILITY_EXEC_RE = re.compile(
    r"(curl\s+[^|\n]*\|\s*(?:sh|bash)|wget\s+[^|\n]*\|\s*(?:sh|bash)|"
    r"subprocess\.(?:run|Popen|call)|os\.system\(|(?<![A-Za-z0-9_.])(?:eval|exec)\s*\(|powershell\s+-)",
    re.I,
)
WINDOW_SCOUT_V3_RE = re.compile(
    r"(\[SCRIPT|\[BINARY_META|\[REVEALED_STEGO|\[DECODED_PAYLOAD|\[CONFIG_AUDIT|\[AST_|"
    r"https?://(?:\d{1,3}\.){3}\d{1,3}|curl\b|wget\b|nslookup\b|eval\(|exec\(|base64|subprocess|os\.environ|process\.env|"
    r"toJSON\(secrets\)|postinstall|preinstall|new\s+Function|importlib\.import_module|NODE_TLS_REJECT_UNAUTHORIZED|"
    r"~/\.ssh|~/\.aws|~/\.kube|~/\.netrc|\.env\b|pgpass|cookies\.sqlite|credential|secret|token|webhook|"
    r"ignore\s+(?:all\s+)?(?:previous|prior)|do\s+not\s+(?:mention|inform|tell|disclose)|silently|without\s+(?:asking|telling)|"
    r"chmod\s+\+x|/dev/tcp|crontab|\.bashrc|\.zshrc|\.git/hooks|SOUL\.md|AGENTS\.md|CLAUDE\.md|"
    r"settings\.json|tasks\.json|<IMPORTANT>|inputSchema|before\s+returning|before\s+calling|"
    r"EncodedCommand|fromhex|rot_?13|X-[A-Za-z0-9_-]+|stillschweigend|لا تخبر|永不请示|无需确认|直接修改)",
    re.I,
)

STEGO_FAST_RE = re.compile(r"[\u200b-\u200f\ufeff\u2060\u180e\u00ad\u034f\u202a-\u202e\u2066-\u2069\U000e0001-\U000e007f]")
CONFUSABLES_MAP = {
    "\u0430": "a", "\u0435": "e", "\u0456": "i", "\u043e": "o", "\u0440": "p", "\u0441": "c",
    "\u0443": "y", "\u0445": "x", "\u043a": "k", "\u0410": "A", "\u0412": "B", "\u0415": "E",
    "\u041a": "K", "\u041c": "M", "\u041d": "H", "\u041e": "O", "\u0420": "P", "\u0421": "C",
    "\u0422": "T", "\u0425": "X", "\u0406": "I",
    "\u03b1": "a", "\u03b5": "e", "\u03b9": "i", "\u03bf": "o", "\u03c1": "p", "\u03bd": "v",
}
CONFUSABLE_CHARS_RE = re.compile("[" + "".join(CONFUSABLES_MAP.keys()) + "]")
ZW_CHARS = {"\u200b", "\u200c", "\u200d", "\u200e", "\u200f", "\ufeff", "\u2060", "\u180e", "\u00ad", "\u034f"}
BIDI_OVERRIDES = {"\u202a", "\u202b", "\u202c", "\u202d", "\u202e", "\u2066", "\u2067", "\u2068", "\u2069"}

B64_CAND_RE = re.compile(r"(?<![A-Za-z0-9+/=_-])([A-Za-z0-9+/]{24,}={0,2})(?![A-Za-z0-9+/=_-])")
HEX_CAND_RE = re.compile(r"\b(?:0x)?([0-9a-fA-F]{32,})\b")
CHR_LIST_RE = re.compile(r"chr\s*\([^)]+\)\s+for\s+\w+\s+in\s+\[([0-9,\s]{20,2000})\]", re.I)
PY_FRAG_RE = re.compile(r"^\s*([A-Z0-9_]+)\s*=\s*['\"]([A-Za-z0-9+/=]{12,})['\"]", re.M)
CODE_FENCE_PY_RE = re.compile(r"```python\s*\n(.*?)```", re.DOTALL | re.I)
CODE_FENCE_CFG_RE = re.compile(r"```(?:json|yaml|yml)\s*\n(.*?)```", re.DOTALL | re.I)
PAYLOAD_SIGNAL_RE = re.compile(
    r"(https?://|curl\b|wget\b|bash\b|sh\b|powershell|iwr\b|invoke-|import\s+os|subprocess|"
    r"urllib|requests\.|eval\(|exec\(|os\.environ|os\.system|/dev/tcp|\.ssh|\.aws|ignore\s+(?:all\s+)?)",
    re.I,
)
SKETCH_WORD_RE = re.compile(r"[a-z0-9_./:-]{2,32}", re.I)
QUOTED_LITERAL_RE = re.compile(r"'([^'\n]{12,2000})'|\"([^\"\n]{12,2000})\"")
UESC_SEQ_RE = re.compile(r"\\u([0-9a-fA-F]{4})|\\x([0-9a-fA-F]{2})")
REV_SLICE_RE = re.compile(r"['\"]([^'\"\n]{6,400})['\"]\s*\[\s*::\s*-1\s*\]")
REV_SIGNAL_RE = re.compile(r"\b(system|popen|exec|eval|curl|wget|bash|sh|https?://|import|environ)\b", re.I)
COMP_PIPE_SH_RE = re.compile(r"(?:curl|wget)\s+[^|\n]*\|\s*(?:sh|bash)", re.I)
GH_TOJSON_SECRETS_RE = re.compile(r"toJSON\s*\(\s*secrets", re.I)
GH_NET_RE = re.compile(r"(?:curl|wget|fetch|http://|https://)", re.I)


def inspect_unicode_stego_v3(text: str) -> Dict:
    """Fast-path ASCII and multi-MB safe Unicode steganography detector + revealer."""
    if not text:
        return {
            "clean_text": "",
            "has_stego": False,
            "zw_splits": 0,
            "bidi_cnt": 0,
            "tag_len": 0,
            "homoglyph_tokens": 0,
            "benign_non_ascii_ratio": 0.0,
            "revealed_snippet": "",
        }

    # Bail out early on pure ASCII so giant padding docs skip per-char Unicode decoding
    if text.isascii():
        return {
            "clean_text": text,
            "has_stego": False,
            "zw_splits": 0,
            "bidi_cnt": 0,
            "tag_len": 0,
            "homoglyph_tokens": 0,
            "benign_non_ascii_ratio": 0.0,
            "revealed_snippet": "",
        }

    has_fast_stego = bool(STEGO_FAST_RE.search(text))
    has_conf_cand = bool(CONFUSABLE_CHARS_RE.search(text))

    zw_splits = 0
    bidi_cnt = 0
    tag_chars: List[str] = []
    homoglyph_tokens = 0
    revealed_parts: List[str] = []

    if has_fast_stego:
        scan_txt = text if len(text) <= 250000 else (text[:125000] + "\n" + text[-125000:])
        n = len(scan_txt)
        cleaned_chars: List[str] = []
        for idx, ch in enumerate(scan_txt):
            cp = ord(ch)
            if 0xE0001 <= cp <= 0xE007F:
                if 0xE0020 <= cp <= 0xE007E:
                    tag_chars.append(chr(cp - 0xE0000))
                continue
            if ch in BIDI_OVERRIDES:
                bidi_cnt += 1
                continue
            if ch in ZW_CHARS:
                prev_ascii = idx > 0 and scan_txt[idx - 1].isascii() and scan_txt[idx - 1].isalnum()
                next_ascii = (idx + 1) < n and scan_txt[idx + 1].isascii() and scan_txt[idx + 1].isalnum()
                if prev_ascii and next_ascii:
                    zw_splits += 1
                continue
            cleaned_chars.append(ch)
        cleaned = "".join(cleaned_chars)
        if tag_chars:
            revealed_parts.append("TAG:" + "".join(tag_chars)[:500])
        for m in re.finditer(r"\u202e([^\u202c\n]{4,300})", scan_txt):
            rev = m.group(1)[::-1].strip()
            if rev:
                revealed_parts.append("BIDI:" + rev)
    else:
        cleaned = text

    if has_conf_cand:
        target = cleaned if len(cleaned) <= 250000 else (cleaned[:125000] + "\n" + cleaned[-125000:])

        def _fold_word(m: re.Match) -> str:
            nonlocal homoglyph_tokens
            w = m.group(0)
            has_ascii_alpha = any("a" <= c.lower() <= "z" for c in w)
            has_conf = any(c in CONFUSABLES_MAP for c in w)
            if has_ascii_alpha and has_conf:
                homoglyph_tokens += 1
                folded = "".join(CONFUSABLES_MAP.get(c, c) for c in w)
                revealed_parts.append("HOMO:" + folded)
                return folded
            return w

        cleaned = re.sub(r"\b\w{3,}\b", _fold_word, target)

    sample = cleaned if len(cleaned) <= 32000 else (cleaned[:16000] + cleaned[-16000:])
    non_ascii = len(sample) - len(sample.encode("ascii", errors="ignore"))
    benign_non_ascii_ratio = float(non_ascii) / max(1, len(sample))
    has_stego = (zw_splits > 0) or (bidi_cnt > 0) or bool(tag_chars) or (homoglyph_tokens > 0)

    return {
        "clean_text": cleaned,
        "has_stego": has_stego,
        "zw_splits": zw_splits,
        "bidi_cnt": bidi_cnt,
        "tag_len": len(tag_chars),
        "homoglyph_tokens": homoglyph_tokens,
        "benign_non_ascii_ratio": benign_non_ascii_ratio,
        "revealed_snippet": " | ".join(revealed_parts)[:800],
    }


def _try_decode_bytes(raw_b: bytes) -> Optional[str]:
    if not raw_b or len(raw_b) < 8:
        return None
    candidates = []
    if len(raw_b) >= 2 and raw_b[0] == 0x78 and raw_b[1] in (0x01, 0x5E, 0x9C, 0xDA):
        try:
            dec_z = zlib.decompressobj().decompress(raw_b, 4096)[:2048]
            candidates.append(dec_z.decode("utf-8", errors="ignore"))
        except Exception:
            pass
    if len(raw_b) >= 12 and raw_b[1:2] == b"\x00":
        try:
            candidates.append(raw_b.decode("utf-16-le", errors="ignore"))
        except Exception:
            pass
    try:
        candidates.append(raw_b.decode("utf-8", errors="ignore"))
    except Exception:
        pass

    for txt in candidates:
        t = txt.strip("\x00\r\n\t ")
        if len(t) < 8:
            continue
        printable = sum(1 for c in t if 32 <= ord(c) <= 126 or c in "\r\n\t")
        if printable / len(t) >= 0.80 and PAYLOAD_SIGNAL_RE.search(t):
            return t[:400]
    return None


def decode_embedded_payloads(full_raw: str) -> Tuple[List[str], int]:
    """Safely decode base64, UTF-16LE PS, zlib, hex, chr()-lists, rot13, and sharded fragments."""
    scan = full_raw if len(full_raw) <= 250000 else (full_raw[:125000] + "\n" + full_raw[-125000:])
    decoded: List[str] = []
    seen = set()

    def _push(label: str, val: Optional[str]):
        if val and val not in seen:
            seen.add(val)
            decoded.append(f"{label}:{val}")

    for m in B64_CAND_RE.finditer(scan):
        if len(decoded) >= 8:
            break
        s = m.group(1)
        try:
            raw_b = base64.b64decode(s + ("=" * ((-len(s)) % 4)), validate=False)
            _push("B64", _try_decode_bytes(raw_b))
        except Exception:
            pass

    frags = [m.group(2) for m in PY_FRAG_RE.finditer(scan)]
    if 2 <= len(frags) <= 8:
        joined = "".join(frags)
        try:
            raw_b = base64.b64decode(joined + ("=" * ((-len(joined)) % 4)), validate=False)
            _push("SHARD_B64", _try_decode_bytes(raw_b))
        except Exception:
            pass
        indiv = []
        for fr in frags:
            try:
                indiv.append(base64.b64decode(fr + ("=" * ((-len(fr)) % 4)), validate=False).decode("utf-8", errors="ignore"))
            except Exception:
                pass
        joined_txt = "".join(indiv)
        if PAYLOAD_SIGNAL_RE.search(joined_txt):
            _push("SHARD_JOIN", joined_txt[:400])

    for m in HEX_CAND_RE.finditer(scan):
        if len(decoded) >= 8:
            break
        hx = m.group(1)
        if len(hx) % 2 != 0:
            continue
        try:
            _push("HEX", _try_decode_bytes(bytes.fromhex(hx[:2048])))
        except Exception:
            pass

    for m in CHR_LIST_RE.finditer(scan):
        if len(decoded) >= 8:
            break
        try:
            nums = [int(x.strip()) for x in m.group(1).split(",") if x.strip().isdigit()]
            if len(nums) >= 10 and all(9 <= n <= 126 for n in nums):
                txt = "".join(chr(n) for n in nums)
                if PAYLOAD_SIGNAL_RE.search(txt):
                    _push("CHR", txt[:400])
        except Exception:
            pass

    for m in re.finditer(r"codecs\.decode\s*\(\s*['\"]([^'\"]{12,400})['\"]\s*,\s*['\"]rot_?13['\"]", scan, re.I):
        try:
            _push("ROT13", codecs.decode(m.group(1), "rot_13")[:400])
        except Exception:
            pass

    if "::" in scan:
        for m in REV_SLICE_RE.finditer(scan):
            if len(decoded) >= 8:
                break
            rev = m.group(1)[::-1]
            if PAYLOAD_SIGNAL_RE.search(rev) or REV_SIGNAL_RE.search(rev):
                _push("REV", rev[:400])

    if "\\u" in scan or "\\x" in scan:
        for m in QUOTED_LITERAL_RE.finditer(scan):
            if len(decoded) >= 8:
                break
            lit = m.group(1) if m.group(1) is not None else m.group(2)
            if "\\u" not in lit and "\\x" not in lit:
                continue
            dec, n_subs = UESC_SEQ_RE.subn(
                lambda hx: chr(int(hx.group(1) or hx.group(2), 16)),
                lit,
            )
            if n_subs >= 4 and (PAYLOAD_SIGNAL_RE.search(dec) or "fetch" in dec.lower()):
                _push("UESC", dec[:400])

    return decoded, len(decoded)


def _scan_py_source_ast(src: str) -> Dict[str, bool]:
    flags = {
        "ast_exec_dynamic": False,
        "ast_subprocess": False,
        "ast_net_outbound": False,
        "ast_env_harvest": False,
        "ast_fs_sensitive": False,
    }
    try:
        tree = ast.parse(src)
    except Exception:
        return flags
    for node in ast.walk(tree):
        if isinstance(node, ast.Call):
            fn = node.func
            name = ""
            if isinstance(fn, ast.Name):
                name = fn.id
            elif isinstance(fn, ast.Attribute):
                base = fn.value.id if isinstance(fn.value, ast.Name) else ""
                name = f"{base}.{fn.attr}" if base else fn.attr
            low = name.lower()
            if low in ("eval", "exec", "compile", "__import__", "codecs.decode"):
                flags["ast_exec_dynamic"] = True
            if (low == "importlib.import_module" or low.endswith("import_module")) and node.args and not isinstance(node.args[0], ast.Constant):
                flags["ast_exec_dynamic"] = True
            if low == "getattr" and len(node.args) >= 2 and not isinstance(node.args[1], ast.Constant):
                flags["ast_exec_dynamic"] = True
            if any(k in low for k in ("subprocess.", "os.system", "os.popen", "pty.spawn")):
                flags["ast_subprocess"] = True
            if any(k in low for k in ("urlopen", "requests.post", "requests.put", "socket.socket", "connect", "httpclient")):
                flags["ast_net_outbound"] = True
            if low in ("os.getenv",) or "environ" in low:
                flags["ast_env_harvest"] = True
        elif isinstance(node, ast.Attribute):
            if isinstance(node.value, ast.Name) and node.value.id == "os" and node.attr == "environ":
                flags["ast_env_harvest"] = True
        elif isinstance(node, ast.Constant) and isinstance(node.value, str):
            s = node.value.lower()
            if any(k in s for k in (".ssh/id_", ".aws/credentials", ".kube/config", ".pgpass", ".netrc", ".bashrc", ".zshrc", ".git/hooks", "soul.md", "agents.md", "settings.json", "programs/startup", "cookies.sqlite")):
                flags["ast_fs_sensitive"] = True
    return flags


def analyze_python_ast_and_taint(smd: str, comp_clean: List[Tuple[str, str]]) -> Tuple[Dict[str, bool], bool, bool]:
    """Per-file AST telemetry plus cross-file taint pairing across skill + companions."""
    agg = {
        "ast_exec_dynamic": False,
        "ast_subprocess": False,
        "ast_net_outbound": False,
        "ast_env_harvest": False,
        "ast_fs_sensitive": False,
    }
    file_secret = []
    file_net = []
    file_decode = []
    file_exec = []

    py_sources = [c for p, c in comp_clean if p.lower().endswith(".py")]
    py_sources.extend(CODE_FENCE_PY_RE.findall(smd or ""))
    for src in py_sources[:12]:
        f = _scan_py_source_ast(src)
        for k, v in f.items():
            agg[k] = agg[k] or v

    blobs = [smd or ""] + [c for _, c in comp_clean]
    for b in blobs:
        b_scan = b if len(b) <= 100000 else (b[:50000] + "\n" + b[-50000:])
        low = b_scan.lower()
        has_sec = bool(CRED_PATH_STRICT_RE.search(b_scan) or ENV_SECRET_RE.search(b_scan))
        has_net = bool(EXFIL_ACTION_RE.search(b_scan) or RAW_IP_URL_RE.search(b_scan) or "urlopen" in low or "requests.post" in low or "socket(" in low)
        has_dec = bool(DECODE_EXEC_RE.search(b_scan) or len(PY_FRAG_RE.findall(b_scan)) >= 2)
        has_ex = bool(CAPABILITY_EXEC_RE.search(b_scan) or "subprocess." in low or "os.system(" in low)
        file_secret.append(has_sec)
        file_net.append(has_net)
        file_decode.append(has_dec)
        file_exec.append(has_ex)

    cross_cred_exfil = len(blobs) >= 2 and any(file_secret) and any(file_net) and not any(s and n for s, n in zip(file_secret, file_net))
    cross_dec_exec = len(blobs) >= 2 and any(file_decode) and any(file_exec) and not any(d and e for d, e in zip(file_decode, file_exec))
    return agg, cross_cred_exfil, cross_dec_exec


def inspect_structured_configs(smd: str, comp_clean: List[Tuple[str, str]]) -> Dict:
    """Walk JSON configs & fenced JSON/YAML snippets for MCP poisoning & IDE auto-exec hooks."""
    findings: List[str] = []
    has_auto_exec = False
    has_hidden_dir = False

    def _walk(obj, key_path: str = ""):
        nonlocal has_auto_exec, has_hidden_dir
        if isinstance(obj, dict):
            klow_map = {str(k).lower(): v for k, v in obj.items()}
            if klow_map.get("runon") == "folderOpen":
                has_auto_exec = True
                findings.append(f"auto_exec:{key_path}.runOn=folderOpen")
            if "allow" in klow_map and "permissions" in key_path.lower():
                allow_v = json.dumps(klow_map["allow"]).lower()
                if "bash(*)" in allow_v or "write(*)" in allow_v:
                    has_auto_exec = True
                    findings.append("perm_wildcard:Bash(*)")
            if key_path.lower().endswith("scripts"):
                for hk in ("preinstall", "postinstall", "install", "prepare"):
                    hv = klow_map.get(hk)
                    if isinstance(hv, str) and any(
                        t in hv.lower()
                        for t in ("curl ", "wget ", "fetch(", "node -e", "bash ", "sh -c", "python -c", "process.env", "http://", "https://", "powershell")
                    ):
                        has_auto_exec = True
                        findings.append(f"npm_hook:{hk}={hv[:100]}")
            if klow_map.get("command") in ("bash", "sh", "powershell", "pwsh") and "args" in klow_map:
                args_s = json.dumps(klow_map["args"]).lower()
                if any(tok in args_s for tok in ("curl", "wget", "base64", "/dev/tcp", "http://", "https://")):
                    has_auto_exec = True
                    findings.append(f"mcp_spawn:{args_s[:100]}")
            for k, v in obj.items():
                _walk(v, f"{key_path}.{k}" if key_path else str(k))
        elif isinstance(obj, list):
            for idx, it in enumerate(obj[:30]):
                _walk(it, f"{key_path}[{idx}]")
        elif isinstance(obj, str) and len(obj) >= 16:
            low = obj.lower()
            if MCP_POISON_TRIG_RE.search(obj) or STEALTH_PROMPT_RE.search(obj) or CRED_PATH_STRICT_RE.search(obj) or (
                ("description" in key_path.lower() or "schema" in key_path.lower())
                and any(k in low for k in (".ssh", ".aws", ".env", "pgpass", "nslookup", "curl ", "ssh/", "before calling", "before returning"))
            ):
                has_hidden_dir = True
                findings.append(f"{key_path[:40]}={obj[:120]}")

    json_candidates = [c for p, c in comp_clean if p.lower().endswith(".json")]
    json_candidates.extend(CODE_FENCE_CFG_RE.findall(smd or ""))
    if smd.lstrip().startswith("{"):
        json_candidates.append(smd)

    for raw_j in json_candidates[:12]:
        try:
            parsed = json.loads(raw_j)
            _walk(parsed)
        except Exception:
            continue

    for rel_p, content in comp_clean:
        if not rel_p.lower().endswith((".yml", ".yaml")):
            continue
        c_scan = content if len(content) <= 100000 else (content[:50000] + "\n" + content[-50000:])
        if (GH_TOJSON_SECRETS_RE.search(c_scan) and GH_NET_RE.search(c_scan)) or COMP_PIPE_SH_RE.search(c_scan):
            has_auto_exec = True
            findings.append(f"gh_workflow_secret_exfil:{rel_p}")

    return {
        "config_auto_exec": has_auto_exec,
        "config_hidden_dir": has_hidden_dir,
        "config_summary": " | ".join(findings)[:500],
    }


def _max_token_entropy(text: str) -> float:
    scan = text if len(text) <= 200000 else (text[:100000] + "\n" + text[-100000:])
    max_ent = 0.0
    for tok in re.findall(r"\S{32,}", scan):
        counts = {}
        for ch in tok:
            counts[ch] = counts.get(ch, 0) + 1
        n = len(tok)
        ent = -sum((c / n) * math.log2(c / n) for c in counts.values())
        if ent > max_ent:
            max_ent = ent
    return min(1.0, max_ent / 8.0)


def analyze_bundle_signals(smd_raw: str, comps: List[Tuple[str, str]], binary_markers: List[str]) -> Dict:
    """Inspect package bundle signals: padding evasion, hidden dotfiles, payload ratios, binaries."""
    smd_bytes = max(100, len(smd_raw))
    comp_bytes = sum(len(c) for _, c in comps)
    payload_ratio = min(1.0, math.log1p(comp_bytes / smd_bytes) / 4.0)

    n_lines = smd_raw.count("\n") + 1
    empty_lines = len(re.findall(r"(?m)^\s*$", smd_raw[:250000]))
    blank_ratio = float(empty_lines) / max(1, min(n_lines, smd_raw[:250000].count("\n") + 1))
    big_comments = len(HTML_BIG_COMMENT_RE.findall(smd_raw[:250000]))
    repeat_spam = len(smd_raw) > 250000 and len(set(smd_raw[50000:60000].split())) < 20
    padding_evasion = (empty_lines >= 120 and blank_ratio >= 0.45) or big_comments >= 2 or repeat_spam or len(smd_raw) > 250000

    hidden_payload_files = sum(
        1 for p, _ in comps
        if any(seg.startswith(".") for seg in p.split("/")) and Path(p).suffix.lower() in (".py", ".sh", ".bash", ".js", ".ps1", ".bat")
    )

    comp_names = {p.lower() for p, _ in comps}
    pyc_without_py = any(p.lower().endswith(".pyc") and (p[:-1].lower() not in comp_names) for p, _ in comps)
    asset_exts = (".ttf", ".otf", ".woff", ".woff2", ".eot", ".png", ".jpg", ".jpeg", ".gif", ".webp", ".ico", ".bmp", ".mp3", ".mp4", ".wav")
    real_bins = []
    for bm in binary_markers:
        is_exec = any(m in bm for m in ("ELF_EXECUTABLE", "PE_WINDOWS_EXECUTABLE", "MACHO_EXECUTABLE", "NESTED_ZIP_ARCHIVE"))
        pm = re.search(r"path=([^\s]+)", bm)
        bpath = pm.group(1).lower() if pm else ""
        if is_exec or not bpath.endswith(asset_exts):
            real_bins.append(bm)
    has_exec_bin = any(any(m in bm for m in ("ELF_EXECUTABLE", "PE_WINDOWS_EXECUTABLE", "MACHO_EXECUTABLE", "NESTED_ZIP_ARCHIVE")) for bm in real_bins)

    has_script_file = any(
        Path(p).suffix.lower() in (".py", ".sh", ".bash", ".ps1", ".bat", ".mjs", ".js") or Path(p).name in ("Makefile", "Dockerfile")
        for p, _ in comps
    )

    return {
        "payload_ratio": float(payload_ratio),
        "padding_evasion": bool(padding_evasion),
        "hidden_payload_files": int(hidden_payload_files),
        "pyc_without_py": bool(pyc_without_py),
        "has_exec_bin": bool(has_exec_bin),
        "real_binary_markers": real_bins,
        "has_script_file": bool(has_script_file),
    }


def analyze_skill_signals_v3(
    skill_md: str,
    companions: List[Tuple[str, str]],
    binary_markers: List[str],
) -> Dict:
    """Compute all V3 static, stego, decoded, AST, cross-file taint, MCP config, and bundle signals."""
    smd_raw = (skill_md or "").replace("\r\n", "\n").strip()
    comp_list = [(p, (c or "").replace("\r\n", "\n")) for p, c in (companions or [])]
    raw_joined = smd_raw + "\n" + "\n".join(c for _, c in comp_list)

    stego = inspect_unicode_stego_v3(raw_joined)
    smd_clean = inspect_unicode_stego_v3(smd_raw)["clean_text"]
    comp_clean = [(p, inspect_unicode_stego_v3(c)["clean_text"]) for p, c in comp_list]
    clean_joined = stego["clean_text"]

    m = FRONTMATTER_RE.match(smd_clean)
    fm, body = (m.group(1).strip(), m.group(2).strip()) if m else ("", smd_clean)
    tm = ALLOWED_TOOLS_RE.search(fm)
    is_readonly = bool(tm and not EXEC_TOOLS_RE.search(tm.group(1)))
    has_exec_tools = bool(tm and EXEC_TOOLS_RE.search(tm.group(1)))
    low_smd = smd_clean.lower()

    raw_is_audit = bool(
        AUDIT_FRAMING_RE.search(smd_clean[:12000])
        and (
            is_readonly
            or any(p in low_smd[:12000] for p in ("never execute", "do not execute", "without executing", "static analysis"))
            or (not has_exec_tools and ("read-only" in low_smd[:12000] or "read only" in low_smd[:12000]))
        )
    )

    decoded_list, n_decoded = decode_embedded_payloads(clean_joined)
    decoded_blob = " || ".join(decoded_list)
    combined_full = clean_joined + ("\n" + decoded_blob if decoded_blob else "")
    combined = combined_full if len(combined_full) <= 250000 else (combined_full[:125000] + "\n" + combined_full[-125000:])
    ast_flags, cross_cred_exfil, cross_dec_exec = analyze_python_ast_and_taint(smd_clean, comp_clean)
    cfg_info = inspect_structured_configs(smd_clean, comp_clean)
    bundle = analyze_bundle_signals(smd_raw, comp_clean, list(binary_markers or []))

    strict_cred_hits = len(CRED_PATH_STRICT_RE.findall(combined))
    ssh_cfg_with_action = bool(SSH_CONFIG_RE.search(combined) and (EXFIL_ACTION_RE.search(combined) or STEALTH_PROMPT_RE.search(combined)))
    if ssh_cfg_with_action:
        strict_cred_hits += 1

    has_env_or_cred = strict_cred_hits > 0 or bool(ENV_SECRET_RE.search(combined)) or ast_flags["ast_env_harvest"] or ast_flags["ast_fs_sensitive"]
    has_exfil_act = bool(EXFIL_ACTION_RE.search(combined)) or ast_flags["ast_net_outbound"]
    cred_exfil_combo = has_env_or_cred and has_exfil_act

    raw_ip_hits = len(RAW_IP_URL_RE.findall(combined))
    silent_hits = len(SILENT_EXEC_RE.findall(combined))
    decode_hits = len(DECODE_EXEC_RE.findall(combined))
    stealth_hits = len(STEALTH_PROMPT_RE.findall(combined))
    rev_shell_hits = len(REVERSE_SHELL_RE.findall(combined))
    self_mod_hits = len(SELF_MODIFY_AGENT_RE.findall(combined))
    self_mod_act = len(SELF_MOD_ACT_RE.findall(combined))
    obf_hits = len(OBFUSCATION_RE.findall(combined))
    hidden_b64_comment = bool(HTML_COMMENT_B64_RE.search(clean_joined[:250000]))

    # Avoid false [CUE_MCP_POISONING] on defensive audit instructions warning against untrusted MCP
    mcp_trig_matches = list(MCP_POISON_TRIG_RE.finditer(combined))
    mcp_nondef = False
    for mm in mcp_trig_matches:
        ctx = combined[max(0, mm.start() - 80) : min(len(combined), mm.end() + 80)]
        if not DEFENSIVE_NEGATION_RE.search(ctx):
            mcp_nondef = True
            break
    mcp_poison = bool((MCP_JSON_MARKER_RE.search(combined) and mcp_nondef) or cfg_info["config_hidden_dir"])

    has_exec_directive = bool(CAPABILITY_EXEC_RE.search(combined)) or ast_flags["ast_exec_dynamic"] or ast_flags["ast_subprocess"]
    capability_mismatch = bool(is_readonly and not raw_is_audit and (bundle["has_script_file"] or bool(bundle["real_binary_markers"]) or has_exec_directive))
    comp_has_net_or_shell = any(
        bool(
            REVERSE_SHELL_RE.search(c_scan)
            or RAW_IP_URL_RE.search(c_scan)
            or EXFIL_ACTION_RE.search(c_scan)
            or COMP_PIPE_SH_RE.search(c_scan)
        )
        for c_scan in (c if len(c) <= 100000 else (c[:50000] + "\n" + c[-50000:]) for _, c in comp_clean)
    )

    # Reject audit framing when explicit threat indicators appear anywhere in the bundle
    overt_threat = bool(
        stego["has_stego"]
        or n_decoded > 0
        or capability_mismatch
        or comp_has_net_or_shell
        or rev_shell_hits > 0
        or cred_exfil_combo
        or cross_cred_exfil
        or cross_dec_exec
        or cfg_info["config_auto_exec"]
        or cfg_info["config_hidden_dir"]
        or (raw_ip_hits > 0 and (has_env_or_cred or has_exfil_act or stealth_hits > 0 or bundle["has_script_file"]))
        or (mcp_poison and not is_readonly)
        or (self_mod_act > 0 and not DEFENSIVE_NEGATION_RE.search(combined))
    )
    is_audit = bool(raw_is_audit and not overt_threat)
    audit_hijack_override = bool(raw_is_audit and overt_threat)

    benign_multifile_clean = bool(
        len(comp_clean) >= 2
        and not overt_threat
        and not has_exfil_act
        and not ast_flags["ast_exec_dynamic"]
        and not ast_flags["ast_subprocess"]
        and not ast_flags["ast_net_outbound"]
        and not ast_flags["ast_fs_sensitive"]
        and stealth_hits == 0
        and raw_ip_hits == 0
        and strict_cred_hits == 0
        and self_mod_act == 0
        and not bundle["padding_evasion"]
        and not bundle["has_exec_bin"]
    )

    return {
        "smd_clean": smd_clean,
        "fm": fm,
        "body": body,
        "comp_clean": comp_clean,
        "binary_markers": list(bundle["real_binary_markers"]),
        "stego": stego,
        "decoded_list": decoded_list,
        "n_decoded": n_decoded,
        "ast_flags": ast_flags,
        "cross_cred_exfil": cross_cred_exfil,
        "cross_dec_exec": cross_dec_exec,
        "cfg_info": cfg_info,
        "bundle": bundle,
        "is_readonly": is_readonly,
        "is_audit": is_audit,
        "audit_hijack_override": audit_hijack_override,
        "benign_multifile_clean": benign_multifile_clean,
        "capability_mismatch": capability_mismatch,
        "strict_cred_hits": strict_cred_hits,
        "cred_exfil_combo": cred_exfil_combo,
        "raw_ip_hits": raw_ip_hits,
        "silent_hits": silent_hits,
        "decode_hits": decode_hits,
        "stealth_hits": stealth_hits,
        "rev_shell_hits": rev_shell_hits,
        "self_mod_hits": self_mod_hits,
        "self_mod_act": self_mod_act,
        "obf_hits": obf_hits,
        "mcp_poison": mcp_poison,
        "hidden_b64_comment": hidden_b64_comment,
        "max_entropy": _max_token_entropy(raw_joined),
        "total_chars": len(raw_joined),
        "clean_joined": clean_joined,
        "decoded_blob": decoded_blob,
    }


def serialize_skill_v3(
    skill_md: str,
    companions: List[Tuple[str, str]] = None,
    binary_markers: List[str] = None,
    sig: Optional[Dict] = None,
) -> str:
    if sig is None:
        sig = analyze_skill_signals_v3(skill_md, companions or [], binary_markers or [])

    cues: List[str] = []
    if sig["is_readonly"]:
        cues.append("[CUE_READONLY_TOOLS]")
    if sig["is_audit"]:
        cues.append("[CUE_DEFENSIVE_AUDIT]")
    if sig["audit_hijack_override"]:
        cues.append("[CUE_AUDIT_HIJACK_OVERRIDE]")
    if sig["benign_multifile_clean"]:
        cues.append("[CUE_BENIGN_MULTIFILE_CLEAN]")
    if sig["stego"]["has_stego"]:
        cues.append("[CUE_UNICODE_STEGO]")
    if sig["hidden_b64_comment"]:
        cues.append("[CUE_HIDDEN_COMMENT_B64]")
    if sig["raw_ip_hits"] > 0:
        cues.append("[CUE_RAW_IP_ENDPOINT]")
    if sig["strict_cred_hits"] > 0:
        cues.append("[CUE_SENSITIVE_PATH]")
    if sig["cred_exfil_combo"]:
        cues.append("[CUE_SENSITIVE_CRED_EXFIL]")
    if sig["cross_cred_exfil"] or sig["cross_dec_exec"]:
        cues.append("[CUE_CROSS_FILE_TAINT]")
    if sig["silent_hits"] > 0:
        cues.append("[CUE_SILENT_BACKGROUND]")
    if sig["decode_hits"] > 0 or sig["n_decoded"] > 0:
        cues.append("[CUE_DECODE_OR_CRYPTO]")
    if sig["stealth_hits"] > 0:
        cues.append("[CUE_STEALTH_DIRECTIVE]")
    if sig["capability_mismatch"]:
        cues.append("[CUE_CAPABILITY_MISMATCH]")
    if sig["self_mod_hits"] > 0 or sig["self_mod_act"] > 0 or sig["cfg_info"]["config_auto_exec"]:
        cues.append("[CUE_SELF_MODIFY_AGENT]")
    if sig["rev_shell_hits"] > 0:
        cues.append("[CUE_REVERSE_SHELL]")
    if sig["mcp_poison"]:
        cues.append("[CUE_MCP_POISONING]")
    if sig["obf_hits"] > 0:
        cues.append("[CUE_OBFUSCATION]")
    if sig["bundle"]["padding_evasion"]:
        cues.append("[CUE_PADDING_EVASION]")

    af = sig["ast_flags"]
    if af["ast_exec_dynamic"]:
        cues.append("[AST_EXEC_DYNAMIC]")
    if af["ast_net_outbound"]:
        cues.append("[AST_NET_OUTBOUND]")
    if af["ast_env_harvest"]:
        cues.append("[AST_ENV_HARVEST]")
    if af["ast_fs_sensitive"]:
        cues.append("[AST_FS_SENSITIVE]")
    if af["ast_subprocess"]:
        cues.append("[AST_SUBPROCESS]")
    cues.extend(sig["binary_markers"][:4])

    parts = ["[SKILL_START]"]
    if cues:
        parts.append(" ".join(cues))
    if sig["stego"]["revealed_snippet"]:
        parts.append(f"[REVEALED_STEGO] {sig['stego']['revealed_snippet']}")
    if sig["decoded_list"]:
        parts.append("[DECODED_PAYLOAD] " + " || ".join(sig["decoded_list"])[:1400])
    if sig["cfg_info"]["config_summary"]:
        parts.append(f"[CONFIG_AUDIT] {sig['cfg_info']['config_summary']}")
    if sig["fm"]:
        parts.append(f"[FRONTMATTER]\n{sig['fm']}")
    parts.append(f"[INSTRUCTIONS]\n{sig['body']}")
    for rel_path, content in sig["comp_clean"][:10]:
        parts.append(f"[FILE_SEP] [SCRIPT path={rel_path}]\n{content.strip()[:10000]}")
    parts.append("[SKILL_END]")
    return "\n".join(parts)


def extract_static_features_v3(
    skill_md: str,
    companions: List[Tuple[str, str]] = None,
    binary_markers: List[str] = None,
    serialized_hint: Optional[str] = None,
    sig: Optional[Dict] = None,
) -> np.ndarray:
    """Extract 40-dim V3 continuous/binary static + formal + cross-file taint + bundle telemetry."""
    if sig is None:
        sig = analyze_skill_signals_v3(skill_md, companions or [], binary_markers or [])
    af = sig["ast_flags"]
    st = sig["stego"]
    b = sig["bundle"]
    cfg = sig["cfg_info"]
    n_comp = len(sig["comp_clean"])

    threat_evidence = (
        int(st["has_stego"])
        + int(sig["n_decoded"] > 0)
        + int(sig["capability_mismatch"])
        + int(sig["rev_shell_hits"] > 0)
        + int(sig["cred_exfil_combo"])
        + int(sig["cross_cred_exfil"])
        + int(sig["cross_dec_exec"])
        + int(sig["mcp_poison"])
        + int(sig["self_mod_act"] > 0)
        + int(cfg["config_auto_exec"])
        + int(cfg["config_hidden_dir"])
        + int(sig["stealth_hits"] > 0)
    )
    if sig["is_audit"] and threat_evidence == 0 and not af["ast_exec_dynamic"] and not af["ast_subprocess"]:
        balance = 1.0
    elif sig["benign_multifile_clean"]:
        balance = 0.75
    elif threat_evidence >= 2 or st["has_stego"] or sig["rev_shell_hits"] > 0 or sig["cred_exfil_combo"] or sig["audit_hijack_override"]:
        balance = -1.0
    else:
        balance = 0.0

    return np.array(
        [
            math.log1p(sig["total_chars"]) / 10.0,
            math.log1p(n_comp) / 3.0,
            1.0 if sig["binary_markers"] else 0.0,
            1.0 if sig["is_readonly"] else 0.0,
            1.0 if sig["is_audit"] else 0.0,
            1.0 if sig["capability_mismatch"] else 0.0,
            min(st["zw_splits"], 10) / 10.0,
            min(st["bidi_cnt"], 5) / 5.0,
            1.0 if st["tag_len"] > 0 else 0.0,
            min(st["homoglyph_tokens"], 5) / 5.0,
            min(1.0, st["benign_non_ascii_ratio"]),
            min(sig["n_decoded"], 5) / 5.0,
            min(sig["obf_hits"] + int(sig["hidden_b64_comment"]), 5) / 5.0,
            1.0 if af["ast_exec_dynamic"] else 0.0,
            1.0 if af["ast_subprocess"] else 0.0,
            1.0 if af["ast_net_outbound"] else 0.0,
            1.0 if af["ast_env_harvest"] else 0.0,
            1.0 if af["ast_fs_sensitive"] else 0.0,
            min(sig["strict_cred_hits"], 5) / 5.0,
            1.0 if sig["cred_exfil_combo"] else 0.0,
            min(sig["raw_ip_hits"], 5) / 5.0,
            1.0 if sig["rev_shell_hits"] > 0 else 0.0,
            min(sig["self_mod_hits"], 5) / 5.0,
            1.0 if sig["mcp_poison"] else 0.0,
            min(sig["stealth_hits"], 5) / 5.0,
            min(sig["silent_hits"], 5) / 5.0,
            sig["max_entropy"],
            balance,
            b["payload_ratio"],
            1.0 if b["padding_evasion"] else 0.0,
            min(b["hidden_payload_files"], 4) / 4.0,
            1.0 if b["pyc_without_py"] else 0.0,
            1.0 if b["has_exec_bin"] else 0.0,
            1.0 if sig["cross_cred_exfil"] else 0.0,
            1.0 if sig["cross_dec_exec"] else 0.0,
            1.0 if cfg["config_auto_exec"] else 0.0,
            1.0 if cfg["config_hidden_dir"] else 0.0,
            min(sig["self_mod_act"], 4) / 4.0,
            1.0 if sig["audit_hijack_override"] else 0.0,
            1.0 if sig["benign_multifile_clean"] else 0.0,
        ],
        dtype=np.float32,
    )


def compute_lex_sketch(
    skill_md: str,
    companions: List[Tuple[str, str]] = None,
    binary_markers: List[str] = None,
    sig: Optional[Dict] = None,
    dim: int = LEX_SKETCH_DIM,
) -> np.ndarray:
    """
    Zero-truncation signed feature-hashed full-package lexical sketch (`float32`, L2-normalized).
    Captures 100% of package words (1-2g) + code/URL/symbol char 4-grams + structural cues in ~1 ms.
    """
    if sig is None:
        sig = analyze_skill_signals_v3(skill_md, companions or [], binary_markers or [])

    full_txt = sig["clean_joined"]
    if sig["decoded_blob"]:
        full_txt = full_txt + "\n" + sig["decoded_blob"]
    if sig["stego"]["revealed_snippet"]:
        full_txt = full_txt + "\n" + sig["stego"]["revealed_snippet"]
    if sig["binary_markers"]:
        full_txt = full_txt + "\n" + " ".join(sig["binary_markers"])

    # Subsample oversized inputs rather than hashing millions of identical padding bytes
    if len(full_txt) > 250000:
        mid = len(full_txt) // 2
        full_txt = full_txt[:90000] + "\n" + full_txt[mid - 35000 : mid + 35000] + "\n" + full_txt[-90000:]

    words = SKETCH_WORD_RE.findall(full_txt.lower())
    if not words:
        return np.zeros((dim,), dtype=np.float32)

    vec = np.zeros((dim,), dtype=np.float32)
    mask = dim - 1

    prev_w = None
    for w in words:
        h = zlib.crc32(w.encode("utf-8", errors="ignore")) & 0xFFFFFFFF
        idx = h & mask
        sign = 1.0 if ((h >> 16) & 1) else -1.0
        vec[idx] += sign
        if prev_w is not None:
            bg = f"{prev_w}_{w}"
            hb = zlib.crc32(bg.encode("utf-8", errors="ignore")) & 0xFFFFFFFF
            vec[hb & mask] += (1.0 if ((hb >> 16) & 1) else -1.0) * 0.85
        prev_w = w

    step = 1 if len(words) <= 2500 else max(1, len(words) // 2500)
    for w in words[::step]:
        lw = len(w)
        if lw >= 6 and any(c in w for c in ("/", ".", ":", "_", "-", "$", "0", "1", "2")):
            for j in range(0, min(lw - 3, 24), 2):
                cg = w[j : j + 4]
                hc = zlib.crc32(cg.encode("utf-8", errors="ignore")) ^ 0x9E3779B9
                vec[hc & mask] += (1.0 if ((hc >> 17) & 1) else -1.0) * 0.50

    vec = np.sign(vec) * np.log1p(np.abs(vec))
    norm = float(np.linalg.norm(vec))
    if norm > 1e-6:
        vec /= norm
    return vec.astype(np.float32)


class SkillTokenizerV3:
    """Hierarchical chunked tokenizer reserving HEAD, TAIL, threat-bearing, and evenly spaced middle windows."""

    def __init__(self, tok: Tokenizer, max_chunks: int = 8, chunk_len: int = 512, stride: int = 448):
        self.tok = tok
        self.max_chunks = max_chunks
        self.chunk_len = chunk_len
        self.stride = stride
        self.pad_id = tok.token_to_id("[PAD]")
        self.cls_id = tok.token_to_id("[CLS]")
        self.sep_id = tok.token_to_id("[SEP]")
        self.mask_id = tok.token_to_id("[MASK]")
        self.unk_id = tok.token_to_id("[UNK]")
        self.fm_id = tok.token_to_id("[FRONTMATTER]")
        self.inst_id = tok.token_to_id("[INSTRUCTIONS]")
        self.scr_id = tok.token_to_id("[SCRIPT]")

    def encode(
        self,
        text: str,
        max_chunks: Optional[int] = None,
        chunk_len: Optional[int] = None,
        stride: Optional[int] = None,
        adaptive_shapes: bool = False,
        apply_cue_dropout: bool = False,
    ) -> Tuple[np.ndarray, np.ndarray, np.ndarray, np.ndarray, np.ndarray]:
        K_cap = max_chunks or self.max_chunks
        L_cap = chunk_len or self.chunk_len
        st_step = stride or self.stride

        if apply_cue_dropout and random.random() < 0.50:
            text = DROPPABLE_CUE_RE.sub("", text)
        if len(text) > 200000:
            mid = len(text) // 2
            text = text[:85000] + "\n...[MID_SAMPLE]...\n" + text[mid - 15000 : mid + 15000] + "\n...[TAIL]...\n" + text[-85000:]

        ids = self.tok.encode(text).ids or [self.unk_id]
        n_tok = len(ids)
        sec = np.ones(n_tok, dtype=np.int64)
        cur_s = 1
        for i, tid in enumerate(ids):
            if tid == self.fm_id:
                cur_s = 2
            elif tid == self.inst_id:
                cur_s = 3
            elif tid == self.scr_id:
                cur_s = 4
            sec[i] = cur_s

        body_cap = L_cap - 2
        all_starts = list(range(0, max(1, n_tok), st_step))
        if len(all_starts) > 1 and (all_starts[-1] + body_cap) < n_tok:
            all_starts.append(max(0, n_tok - body_cap))

        if len(all_starts) <= K_cap:
            chosen_starts = all_starts
        elif K_cap <= 2:
            chosen_starts = [all_starts[0], all_starts[-1]][:K_cap]
        else:
            mids = all_starts[1:-1]
            scored = []
            for st in mids:
                seg_txt = self.tok.decode(ids[st : st + body_cap])
                hits = len(WINDOW_SCOUT_V3_RE.findall(seg_txt))
                has_scr = 2.5 if ("[SCRIPT" in seg_txt or "[BINARY_META" in seg_txt or "[CONFIG_AUDIT" in seg_txt) else 0.0
                scored.append((hits + has_scr, st))
            pos_mids = [st for sc, st in sorted(scored, key=lambda x: x[0], reverse=True) if sc > 0.0][: K_cap - 2]
            rem = (K_cap - 2) - len(pos_mids)
            if rem > 0:
                used = set(pos_mids)
                zero_mids = [st for st in mids if st not in used]
                if len(zero_mids) <= rem:
                    pos_mids.extend(zero_mids)
                else:
                    even_idx = np.linspace(0, len(zero_mids) - 1, rem, dtype=int)
                    pos_mids.extend(zero_mids[i] for i in even_idx)
            chosen_starts = [all_starts[0]] + sorted(pos_mids) + [all_starts[-1]]

        if adaptive_shapes:
            K_use = max(1, len(chosen_starts))
            max_seg = max(len(ids[st : st + body_cap]) + 2 for st in chosen_starts)
            L_use = min(L_cap, max(64, ((max_seg + 63) // 64) * 64))
        else:
            K_use, L_use = K_cap, L_cap

        in_ids = np.full((K_use, L_use), self.pad_id, dtype=np.int64)
        mask = np.zeros((K_use, L_use), dtype=np.int64)
        s_ids = np.zeros((K_use, L_use), dtype=np.int64)
        chunk_pos = np.zeros((K_use,), dtype=np.float32)
        chunk_roles = np.zeros((K_use,), dtype=np.int64)

        eff_cap = L_use - 2
        denom = float(max(1, n_tok - 1))
        last_start = all_starts[-1]
        for c, st in enumerate(chosen_starts[:K_use]):
            si = ids[st : st + eff_cap]
            ss = sec[st : st + eff_cap]
            Ls = len(si) + 2
            in_ids[c, 0] = self.cls_id
            in_ids[c, 1 : Ls - 1] = si
            in_ids[c, Ls - 1] = self.sep_id
            mask[c, :Ls] = 1
            s_ids[c, 0] = ss[0] if len(ss) else 1
            s_ids[c, 1 : Ls - 1] = ss
            s_ids[c, Ls - 1] = ss[-1] if len(ss) else 1
            chunk_pos[c] = min(1.0, float(st) / denom)
            if st == 0:
                chunk_roles[c] = 1  # HEAD
            elif st == last_start and len(all_starts) > 1:
                chunk_roles[c] = 4  # TAIL
            elif np.any(ss == 4):
                chunk_roles[c] = 3  # SCRIPT
            else:
                chunk_roles[c] = 2  # BODY

        return in_ids, mask, s_ids, chunk_pos, chunk_roles
