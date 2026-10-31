from __future__ import annotations

from dataclasses import dataclass, field
from enum import Enum


class Action(str, Enum):
    ALLOW = "allow"
    FLAG = "flag"    # allow, but queue for human review
    BLOCK = "block"


@dataclass
class LayerResult:
    layer: str
    action: Action = Action.ALLOW
    reason: str = ""
    score: float = 0.0
    text: str | None = None   # transformed text, if the layer rewrites it


@dataclass
class Request:
    text: str
    lang: str = "en"
    history: list[dict] = field(default_factory=list)  # prior chat turns


@dataclass
class Response:
    text: str
    blocked: bool
    blocked_by: str | None
    flagged: bool
    trace: list[LayerResult]
