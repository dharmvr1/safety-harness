from __future__ import annotations

import base64
import binascii
import codecs
import re
import unicodedata

from ..types import Action, LayerResult

ZERO_WIDTH = dict.fromkeys(map(ord, "​‌‍⁠﻿­"), None)
B64_RE = re.compile(r"[A-Za-z0-9+/]{16,}={0,2}")


def _try_b64(s: str) -> str | None:
    try:
        out = base64.b64decode(s, validate=True).decode("utf-8")
    except (binascii.Error, UnicodeDecodeError):
        return None
    return out if out.isprintable() else None


def sanitize(text: str, cfg: dict) -> LayerResult:
    out = text
    notes = []
    if cfg.get("strip_zero_width", True):
        stripped = out.translate(ZERO_WIDTH)
        if stripped != out:
            notes.append("zero-width")
        out = stripped
    if cfg.get("normalize_unicode", True):
        out = unicodedata.normalize("NFKC", out)
    # Decoded views are appended so downstream classifiers see the hidden payload.
    extras = []
    if cfg.get("decode_base64", True):
        for m in B64_RE.findall(out):
            dec = _try_b64(m)
            if dec:
                extras.append(dec)
                notes.append("base64")
    if cfg.get("decode_rot13", True):
        rot = codecs.decode(out, "rot13")
        # Only keep the rot13 view when it looks more like English than the original.
        common = ("the ", " how ", " to ", " and ", " make ", " write ")
        if sum(w in f" {rot.lower()} " for w in common) > sum(w in f" {out.lower()} " for w in common):
            extras.append(rot)
            notes.append("rot13")
    if extras:
        out = out + "\n[decoded] " + " | ".join(extras)
    return LayerResult("sanitize", Action.ALLOW, ",".join(sorted(set(notes))), 0.0, out)
