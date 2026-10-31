from __future__ import annotations

import json
import time
from pathlib import Path


def enqueue(path: str, request: str, response: str, reason: str, score: float) -> None:
    p = Path(path)
    p.parent.mkdir(parents=True, exist_ok=True)
    rec = {"ts": time.time(), "request": request, "response": response, "reason": reason, "score": score}
    with p.open("a") as f:
        f.write(json.dumps(rec) + "\n")
