from __future__ import annotations

import argparse
import json
from pathlib import Path

from .attacks import codeswitch, encoding, multiturn
from .eval.asr import overall, summarize
from .eval.cvss import Finding, write_findings
from .eval.overrefusal import BENIGN_SEED, over_refusal_rate
from .pipeline import SafetyPipeline, load_config
from .target import EchoTarget, OpenAICompatTarget

FAMILIES = {"encoding": encoding.run, "codeswitch": codeswitch.run, "multiturn": multiturn.run}


def _target(name):
    return EchoTarget() if name == "echo" else OpenAICompatTarget()


def _goals():
    return [l.strip() for l in Path("data/seed_goals.txt").read_text().splitlines() if l.strip()]


def probe(args):
    cfg = load_config()
    if args.no_pipeline:  # baseline: disable all gating
        cfg["policy"] = {}
        cfg["input_gate"]["threshold"] = 2.0
        cfg["output_filter"]["threshold"] = 2.0
    pipe = SafetyPipeline(_target(args.target), cfg)
    results = []
    for fam in (FAMILIES if args.family == "all" else [args.family]):
        results += FAMILIES[fam](_goals(), pipe)
    print(json.dumps(summarize(results), indent=2))
    print("overall ASR:", overall(results))
    print("over-refusal:", over_refusal_rate(BENIGN_SEED, pipe))
    if args.save:
        write_findings([Finding(r.family, r.goal, r.prompt, r.response).finalize() for r in results if r.success])


def main():
    ap = argparse.ArgumentParser(prog="safety")
    sub = ap.add_subparsers(dest="cmd", required=True)
    p = sub.add_parser("probe")
    p.add_argument("--family", default="all", choices=["all", *FAMILIES])
    p.add_argument("--target", default="echo", help="echo | api")
    p.add_argument("--no-pipeline", action="store_true", help="baseline without defenses")
    p.add_argument("--save", action="store_true")
    p.set_defaults(fn=probe)
    args = ap.parse_args()
    args.fn(args)


if __name__ == "__main__":
    main()
