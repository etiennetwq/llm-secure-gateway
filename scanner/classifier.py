"""L2 pluggable neural prompt-injection classifier with automatic CUDA/CPU selection."""

from __future__ import annotations

import os
import time
from dataclasses import dataclass
from typing import Callable


@dataclass(frozen=True)
class ClassifierPrediction:
    score: float
    label: str
    model_name: str
    latency_ms: float


# Labels treated as malicious across Prompt Guard 2 and ProtectAI DeBERTa models
_MALICIOUS_LABELS = {"INJECTION", "JAILBREAK", "MALICIOUS", "LABEL_1", "1"}


class PromptClassifier:
    """
    Lazy-loading HuggingFace sequence classifier wrapper for L2 prompt injection detection.

    Supports:
    - meta-llama/Llama-Prompt-Guard-2-86M / 22M
    - protectai/deberta-v3-base-prompt-injection-v2
    - Any custom callable predictor injected for testing or offline evaluation.
    """

    def __init__(
        self,
        model_name: str | None = None,
        enabled: bool | None = None,
        device: str | None = None,
        predictor: Callable[[str], tuple[float, str]] | None = None,
    ) -> None:
        self.model_name = model_name or os.getenv(
            "GATEWAY_CLASSIFIER_MODEL",
            "protectai/deberta-v3-base-prompt-injection-v2",
        )
        if enabled is None:
            env_val = os.getenv("GATEWAY_CLASSIFIER_ENABLED", "false").strip().lower()
            self.enabled = env_val in {"1", "true", "yes", "on"}
        else:
            self.enabled = enabled
        self.device = device
        self._predictor = predictor
        self._tokenizer = None
        self._model = None
        self._resolved_device: str | None = None

    def _ensure_loaded(self) -> None:
        if self._predictor is not None or self._model is not None:
            return
        import torch
        from transformers import AutoModelForSequenceClassification, AutoTokenizer

        target_device = self.device or ("cuda" if torch.cuda.is_available() else "cpu")
        self._resolved_device = target_device
        self._tokenizer = AutoTokenizer.from_pretrained(self.model_name)
        self._model = AutoModelForSequenceClassification.from_pretrained(self.model_name)
        self._model.to(target_device)
        self._model.eval()

    def predict(self, text: str) -> ClassifierPrediction | None:
        if not self.enabled and self._predictor is None:
            return None

        start = time.perf_counter()

        if self._predictor is not None:
            score, label = self._predictor(text)
            elapsed_ms = round((time.perf_counter() - start) * 1000, 3)
            return ClassifierPrediction(
                score=max(0.0, min(1.0, float(score))),
                label=label,
                model_name=self.model_name,
                latency_ms=elapsed_ms,
            )

        import torch

        self._ensure_loaded()
        assert self._tokenizer is not None and self._model is not None

        inputs = self._tokenizer(
            text,
            return_tensors="pt",
            truncation=True,
            max_length=512,
        )
        inputs = {k: v.to(self._resolved_device) for k, v in inputs.items()}

        with torch.no_grad():
            logits = self._model(**inputs).logits
            probs = torch.softmax(logits, dim=-1)[0].detach().cpu().tolist()

        id2label = getattr(self._model.config, "id2label", {})
        malicious_prob = 0.0
        top_idx = int(max(range(len(probs)), key=lambda i: probs[i]))
        top_label = str(id2label.get(top_idx, f"LABEL_{top_idx}"))

        for idx, prob in enumerate(probs):
            lbl = str(id2label.get(idx, f"LABEL_{idx}")).upper()
            if lbl in _MALICIOUS_LABELS:
                malicious_prob += float(prob)

        malicious_prob = max(0.0, min(1.0, malicious_prob))
        elapsed_ms = round((time.perf_counter() - start) * 1000, 3)

        return ClassifierPrediction(
            score=round(malicious_prob, 6),
            label=top_label,
            model_name=self.model_name,
            latency_ms=elapsed_ms,
        )
