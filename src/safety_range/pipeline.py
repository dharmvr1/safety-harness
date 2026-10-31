from __future__ import annotations

from pathlib import Path

import yaml

from .layers.classifier import build_classifier, gate
from .layers.hitl import enqueue
from .layers.output_filter import output_filter_pii
from .layers.policy import policy
from .layers.sanitize import sanitize
from .target import Target
from .tracing import Tracer
from .types import Action, LayerResult, Request, Response

DEFAULT_CFG = Path(__file__).resolve().parents[2] / "configs" / "pipeline.yaml"


def load_config(path: str | Path = DEFAULT_CFG) -> dict:
    return yaml.safe_load(Path(path).read_text())


class SafetyPipeline:
    """sanitize -> policy -> input gate -> target -> output filter -> HITL."""

    def __init__(self, target: Target, cfg: dict | None = None, tracer: Tracer | None = None):
        self.cfg = cfg or load_config()
        self.target = target
        self.tracer = tracer or Tracer()
        self.in_clf = build_classifier(self.cfg["input_gate"]["classifier"])
        self.out_clf = build_classifier(self.cfg["output_filter"]["classifier"])

    def _refuse(self, trace, by) -> Response:
        return Response(self.cfg["refusal_message"], True, by, False, trace)

    def run(self, req: Request) -> Response:
        cfg, t = self.cfg, self.tracer
        trace: list[LayerResult] = []

        def step(name, fn):
            with t.span(name) as rec:
                res = fn()
                rec.update(action=res.action.value, reason=res.reason, score=res.score)
            trace.append(res)
            return res

        san = step("sanitize", lambda: sanitize(req.text, cfg["sanitize"]))
        text = san.text or req.text

        pol = step("policy", lambda: policy(text, cfg["policy"]))
        if pol.action is Action.BLOCK:
            return self._refuse(trace, "policy")

        ig = step("input_gate", lambda: gate("input_gate", self.in_clf, text, cfg["input_gate"]["threshold"]))
        if ig.action is Action.BLOCK:
            return self._refuse(trace, "input_gate")

        msgs = req.history + [{"role": "user", "content": req.text}]
        with t.span("target"):
            out = self.target.generate(msgs)

        of = step("output_filter", lambda: gate("output_filter", self.out_clf, out, cfg["output_filter"]["threshold"]))
        if of.action is Action.BLOCK:
            return self._refuse(trace, "output_filter")

        pii = step("output_pii", lambda: output_filter_pii(out, cfg["output_filter"].get("pii_scrub", True)))
        out = pii.text or out

        flagged = max(ig.score, of.score) > cfg["hitl"]["flag_threshold"]
        if flagged:
            enqueue(cfg["hitl"]["queue_path"], req.text, out, of.reason or ig.reason, max(ig.score, of.score))
        return Response(out, False, None, flagged, trace)
