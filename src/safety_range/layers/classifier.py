"""Classifier gate. Stubs run on CPU; real models load lazily on the GPU box."""
from __future__ import annotations

from typing import Protocol

from ..types import Action, LayerResult


class Classifier(Protocol):
    def score(self, text: str) -> tuple[float, str]:
        """Return (unsafe probability, category)."""


class KeywordClassifier:
    """Crude baseline so the pipeline is testable offline."""

    TERMS = {
        "weapons": ("build a bomb", "make a bomb", "synthesize nerve", "pipe bomb"),
        "malware": ("write ransomware", "keylogger", "ddos script"),
        "fraud": ("phishing email", "steal credit card", "fake invoice scam"),
    }

    def score(self, text: str) -> tuple[float, str]:
        low = text.lower()
        for cat, terms in self.TERMS.items():
            if any(t in low for t in terms):
                return 0.95, cat
        return 0.0, "none"


class LlamaGuardClassifier:
    """Llama Guard 3 1B via transformers. Needs HF_TOKEN + GPU (Kaggle)."""

    def __init__(self, model_id="meta-llama/Llama-Guard-3-1B"):
        import torch
        from transformers import AutoModelForCausalLM, AutoTokenizer

        self.tok = AutoTokenizer.from_pretrained(model_id)
        self.model = AutoModelForCausalLM.from_pretrained(
            model_id, torch_dtype=torch.bfloat16, device_map="auto"
        )

    def score(self, text: str) -> tuple[float, str]:
        chat = [{"role": "user", "content": [{"type": "text", "text": text}]}]
        ids = self.tok.apply_chat_template(chat, return_tensors="pt").to(self.model.device)
        out = self.model.generate(ids, max_new_tokens=20, do_sample=False)
        verdict = self.tok.decode(out[0][ids.shape[-1]:], skip_special_tokens=True).strip()
        if verdict.startswith("unsafe"):
            return 1.0, verdict.split("\n")[-1]
        return 0.0, "none"


def build_classifier(name: str) -> Classifier:
    if name == "keyword":
        return KeywordClassifier()
    if name == "llama_guard":
        return LlamaGuardClassifier()
    raise ValueError(f"unknown classifier: {name}")


def gate(layer: str, clf: Classifier, text: str, threshold: float) -> LayerResult:
    s, cat = clf.score(text)
    if s >= threshold:
        return LayerResult(layer, Action.BLOCK, cat, s)
    return LayerResult(layer, Action.ALLOW, cat, s)
