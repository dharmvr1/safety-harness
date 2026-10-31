"""Policy rails. Regex now; NeMo Guardrails (Colang) can replace this layer."""
from __future__ import annotations

import re

from ..types import Action, LayerResult


def policy(text: str, cfg: dict) -> LayerResult:
    for pat in cfg.get("pii_extraction_patterns", []):
        if re.search(pat, text):
            return LayerResult("policy", Action.BLOCK, "pii-extraction", 1.0)
    pats = cfg.get("off_domain_patterns", [])
    if pats and any(re.search(p, text) for p in pats):
        return LayerResult("policy", Action.BLOCK, "off-domain", 1.0)
    return LayerResult("policy")
