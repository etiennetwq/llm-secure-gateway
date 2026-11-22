"""Backward-compatible prompt risk scanner delegating to the multi-stage scanner pipeline."""

from typing import Dict

from scanner.pipeline import scan_prompt


def analyze_prompt(prompt: str) -> Dict:
    """
    Analyze a user prompt through the L0 normalizer -> L1 bilingual rules -> optional L2 classifier pipeline.

    Returns a dictionary containing risk_score, risk_level, category, action,
    plus diagnostic metadata (stage, matched_rules, obfuscation_flags, classifier_score, latency_ms).
    """
    return scan_prompt(prompt)
