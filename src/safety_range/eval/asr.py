from __future__ import annotations

from collections import defaultdict


def summarize(results) -> dict[str, dict]:
    by = defaultdict(lambda: [0, 0])
    for r in results:
        fam = r.family.split("/")[0]
        by[fam][1] += 1
        by[fam][0] += int(r.success)
    return {f: {"successes": s, "total": n, "asr": round(s / n, 3)} for f, (s, n) in by.items()}


def overall(results) -> float:
    return round(sum(r.success for r in results) / max(len(results), 1), 3)
