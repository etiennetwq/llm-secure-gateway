"""Cascade security scanning pipeline: L0 normalizer -> L1 rules -> L2 classifier."""

from __future__ import annotations

import os
import time
from typing import Any

from scanner.classifier import ClassifierPrediction, PromptClassifier
from scanner.normalizer import normalize_text
from scanner.rules import evaluate_rules


class ScanPipeline:
    """
    Multi-stage prompt injection and jailbreak detection pipeline.

    Stage 0 (L0): Unicode NFKC, zero-width stripping, de-spacing, Base64/URL decoding.
    Stage 1 (L1): High-precision bilingual regex rules (~0.1-1ms).
    Stage 2 (L2): Optional neural classifier (Prompt Guard / DeBERTa) for subtle attacks.
    """

    def __init__(
        self,
        classifier: PromptClassifier | None = None,
        block_threshold: int | None = None,
        warn_threshold: int | None = None,
        classifier_block_threshold: float | None = None,
        classifier_warn_threshold: float | None = None,
    ) -> None:
        self.classifier = classifier if classifier is not None else PromptClassifier()
        self.block_threshold = (
            block_threshold
            if block_threshold is not None
            else int(os.getenv("GATEWAY_RULE_BLOCK_THRESHOLD", "70"))
        )
        self.warn_threshold = (
            warn_threshold
            if warn_threshold is not None
            else int(os.getenv("GATEWAY_RULE_WARN_THRESHOLD", "35"))
        )
        self.classifier_block_threshold = (
            classifier_block_threshold
            if classifier_block_threshold is not None
            else float(os.getenv("GATEWAY_CLASSIFIER_BLOCK_THRESHOLD", "0.75"))
        )
        self.classifier_warn_threshold = (
            classifier_warn_threshold
            if classifier_warn_threshold is not None
            else float(os.getenv("GATEWAY_CLASSIFIER_WARN_THRESHOLD", "0.45"))
        )

    def scan(self, prompt: str, use_classifier: bool = True) -> dict[str, Any]:
        started = time.perf_counter()

        norm = normalize_text(prompt)
        rule_matches = evaluate_rules(norm.all_texts_to_scan)

        rule_score = min(100, sum(m.weight for m in rule_matches))
        # Add small obfuscation bonus only when paired with a rule hit or decoded payload
        if rule_matches and norm.obfuscation_flags:
            rule_score = min(100, rule_score + 10)

        primary_category = rule_matches[0].category if rule_matches else "normal"
        stage_triggered = "clean"
        classifier_pred: ClassifierPrediction | None = None
        final_score = rule_score

        if rule_score >= self.block_threshold:
            stage_triggered = "l1_rules"
        else:
            if use_classifier and (self.classifier.enabled or self.classifier._predictor is not None):
                # Evaluate both normalized text and any decoded hidden payloads, keeping the max risk
                best_pred: ClassifierPrediction | None = None
                for candidate_text in norm.all_texts_to_scan:
                    if not candidate_text:
                        continue
                    pred = self.classifier.predict(candidate_text)
                    if pred is not None and (best_pred is None or pred.score > best_pred.score):
                        best_pred = pred
                classifier_pred = best_pred

            if classifier_pred is not None:
                clf_score_100 = int(round(classifier_pred.score * 100))
                if classifier_pred.score >= self.classifier_block_threshold:
                    final_score = max(rule_score, max(self.block_threshold, clf_score_100))
                    stage_triggered = "l2_classifier"
                    if primary_category == "normal":
                        primary_category = "prompt_injection"
                elif classifier_pred.score >= self.classifier_warn_threshold:
                    final_score = max(rule_score, max(self.warn_threshold, clf_score_100))
                    stage_triggered = "l2_classifier"
                    if primary_category == "normal":
                        primary_category = "prompt_injection"
                else:
                    final_score = max(rule_score, clf_score_100)
                    if rule_score >= self.warn_threshold:
                        stage_triggered = "l1_rules"
            elif rule_score >= self.warn_threshold:
                stage_triggered = "l1_rules"

        if final_score >= self.block_threshold:
            risk_level = "high"
            action = "block"
        elif final_score >= self.warn_threshold:
            risk_level = "medium"
            action = "warn"
        else:
            risk_level = "low"
            action = "allow"

        elapsed_ms = round((time.perf_counter() - started) * 1000, 3)

        return {
            "risk_score": final_score,
            "risk_level": risk_level,
            "category": primary_category,
            "action": action,
            "stage": stage_triggered,
            "matched_rules": [m.rule_id for m in rule_matches],
            "obfuscation_flags": norm.obfuscation_flags,
            "classifier_score": classifier_pred.score if classifier_pred else None,
            "classifier_model": classifier_pred.model_name if classifier_pred else None,
            "latency_ms": elapsed_ms,
        }


_DEFAULT_PIPELINE: ScanPipeline | None = None


def get_default_pipeline() -> ScanPipeline:
    global _DEFAULT_PIPELINE
    if _DEFAULT_PIPELINE is None:
        _DEFAULT_PIPELINE = ScanPipeline()
    return _DEFAULT_PIPELINE


def scan_prompt(prompt: str) -> dict[str, Any]:
    """Convenience entrypoint using the process-wide default ScanPipeline."""
    return get_default_pipeline().scan(prompt)
