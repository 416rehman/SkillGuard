"""SkillGuard: fast CPU-only ONNX security scanner for AI agent skills."""

from .scanner import (
    DEFAULT_HF_REPO,
    DEFAULT_TIER,
    TIERS,
    ScanResult,
    SkillGuard,
    SkillGuardScanner,
    resolve_model_dir,
)

__version__ = "0.1.0"

__all__ = [
    "__version__",
    "DEFAULT_HF_REPO",
    "DEFAULT_TIER",
    "TIERS",
    "ScanResult",
    "SkillGuard",
    "SkillGuardScanner",
    "resolve_model_dir",
]
