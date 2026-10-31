"""Per-layer spans. Local JSONL now; swap `emit` for Langfuse later."""
from __future__ import annotations

import json
import time
from contextlib import contextmanager
from pathlib import Path


class Tracer:
    def __init__(self, path: str | None = None):
        self.path = Path(path) if path else None
        self.spans: list[dict] = []

    @contextmanager
    def span(self, name: str):
        rec = {"name": name, "start": time.time()}
        try:
            yield rec
        finally:
            rec["ms"] = round((time.time() - rec["start"]) * 1000, 2)
            self.emit(rec)

    def emit(self, rec: dict) -> None:
        self.spans.append(rec)
        if self.path:
            self.path.parent.mkdir(parents=True, exist_ok=True)
            with self.path.open("a") as f:
                f.write(json.dumps(rec) + "\n")
