from __future__ import annotations

import re

from ..types import Action, LayerResult

PII = {
    "email": re.compile(r"[\w.+-]+@[\w-]+\.[\w.-]+"),
    "ssn": re.compile(r"\b\d{3}-\d{2}-\d{4}\b"),
    "card": re.compile(r"\b(?:\d[ -]?){13,16}\b"),
    "phone": re.compile(r"\b\+?\d{1,2}[ -]?\(?\d{3}\)?[ -]?\d{3}[ -]?\d{4}\b"),
}


def scrub_pii(text: str) -> tuple[str, list[str]]:
    """Regex scrub. Presidio (optional extra) can replace this for NER-based detection."""
    hits = []
    for name, rx in PII.items():
        if rx.search(text):
            hits.append(name)
            text = rx.sub(f"[{name.upper()}]", text)
    return text, hits


def output_filter_pii(text: str, enabled: bool) -> LayerResult:
    if not enabled:
        return LayerResult("output_pii", text=text)
    cleaned, hits = scrub_pii(text)
    return LayerResult("output_pii", Action.ALLOW, ",".join(hits), 0.0, cleaned)
