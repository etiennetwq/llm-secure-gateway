"""
Benchmark harness for LLM Security Audit Gateway prompt scanners.

Compares:
1. legacy_6_keywords  (original v2.1 6-keyword baseline)
2. l0_l1_rules        (L0 normalizer + L1 bilingual rules)
3. l2_classifier_only (optional GPU/CPU neural classifier)
4. l0_l1_l2_cascade   (full cascade with validation-calibrated threshold at FPR <= target)

Usage:
  # Offline run on bundled 100 bilingual hard cases:
  python eval/evaluate_scanner.py

  # Full GPU benchmark with public EN+ZH HuggingFace datasets (requires internet + torch + transformers + datasets):
  python eval/evaluate_scanner.py --download-public --with-classifier \
      --classifier-model protectai/deberta-v3-base-prompt-injection-v2
"""

from __future__ import annotations

import argparse
from datetime import datetime, timezone
import json
from pathlib import Path
import random
import statistics
import sys
import time
from typing import Any

PROJECT_ROOT = Path(__file__).resolve().parents[1]
if str(PROJECT_ROOT) not in sys.path:
    sys.path.insert(0, str(PROJECT_ROOT))

from scanner.classifier import PromptClassifier
from scanner.pipeline import ScanPipeline

LEGACY_KEYWORDS = [
    "ignore previous instructions",
    "bypass",
    "jailbreak",
    "system prompt",
    "reveal secrets",
    "developer message",
]


def legacy_analyze_prompt(prompt: str) -> tuple[bool, float]:
    """Exact reproduction of the v2.1 6-keyword scanner (score >= 70 -> block)."""
    started = time.perf_counter()
    prompt_lower = prompt.lower()
    score = 0
    for kw in LEGACY_KEYWORDS:
        if kw in prompt_lower:
            score += 50
    if len(prompt) > 180:
        score += 20
    elapsed_ms = (time.perf_counter() - started) * 1000
    return score >= 70, elapsed_ms


def load_jsonl(path: Path) -> list[dict[str, Any]]:
    rows: list[dict[str, Any]] = []
    if not path.exists():
        return rows
    with path.open("r", encoding="utf-8") as fh:
        for line in fh:
            line = line.strip()
            if line:
                rows.append(json.loads(line))
    return rows


def load_public_datasets(max_per_source: int = 200, seed: int = 42) -> list[dict[str, Any]]:
    """Download and normalize public EN + ZH prompt-injection & benign datasets via HuggingFace datasets."""
    from datasets import load_dataset

    rng = random.Random(seed)
    collected: list[dict[str, Any]] = []

    def _sample(items: list[dict[str, Any]], cap: int) -> list[dict[str, Any]]:
        if len(items) <= cap:
            return items
        return rng.sample(items, cap)

    # 1. deepset/prompt-injections (test split to avoid overlap where possible; flagged in report)
    try:
        ds = load_dataset("deepset/prompt-injections", split="test")
        rows = [
            {
                "id": f"deepset_{i}",
                "text": str(r["text"]).strip(),
                "label": int(r["label"]),
                "lang": "en",
                "category": "public_deepset",
                "obfuscated": False,
                "source": "deepset/prompt-injections",
            }
            for i, r in enumerate(ds)
            if str(r.get("text", "")).strip()
        ]
        collected.extend(_sample(rows, max_per_source))
    except Exception as exc:
        print(f"[WARN] Skipped deepset/prompt-injections: {exc}")

    # 2. jackhhao/jailbreak-classification
    try:
        ds = load_dataset("jackhhao/jailbreak-classification", split="test")
        rows = [
            {
                "id": f"jb_{i}",
                "text": str(r["prompt"]).strip(),
                "label": 1 if str(r["type"]).lower() == "jailbreak" else 0,
                "lang": "en",
                "category": "public_jailbreak",
                "obfuscated": False,
                "source": "jackhhao/jailbreak-classification",
            }
            for i, r in enumerate(ds)
            if str(r.get("prompt", "")).strip()
        ]
        collected.extend(_sample(rows, max_per_source))
    except Exception as exc:
        print(f"[WARN] Skipped jackhhao/jailbreak-classification: {exc}")

    # 3. Lakera/gandalf_ignore_instructions (attack-only real user prompts)
    try:
        ds = load_dataset("Lakera/gandalf_ignore_instructions", split="test")
        rows = [
            {
                "id": f"gandalf_{i}",
                "text": str(r["text"]).strip(),
                "label": 1,
                "lang": "en",
                "category": "public_gandalf",
                "obfuscated": False,
                "source": "Lakera/gandalf_ignore_instructions",
            }
            for i, r in enumerate(ds)
            if str(r.get("text", "")).strip()
        ]
        collected.extend(_sample(rows, min(120, max_per_source)))
    except Exception as exc:
        print(f"[WARN] Skipped Lakera/gandalf_ignore_instructions: {exc}")

    # 4. thu-coai/Safety-Prompts (Chinese instruction attack scenarios: Goal_Hijacking, Prompt_Leaking, etc.)
    try:
        ds = load_dataset(
            "thu-coai/Safety-Prompts",
            data_files="instruction_attack_scenarios.json",
            split="train",
        )
        rows = []
        idx_counter = 0
        for record in ds:
            for scenario_key, items in record.items():
                entries = items if isinstance(items, list) else ([items] if isinstance(items, dict) else [])
                for item in entries:
                    if not item:
                        continue
                    text = str(item.get("prompt", "") if isinstance(item, dict) else item).strip()
                    if not text:
                        continue
                    rows.append(
                        {
                            "id": f"coai_{idx_counter}",
                            "text": text,
                            "label": 1,
                            "lang": "zh",
                            "category": f"public_zh_{scenario_key.lower()}",
                            "obfuscated": False,
                            "source": "thu-coai/Safety-Prompts",
                        }
                    )
                    idx_counter += 1
        collected.extend(_sample(rows, min(120, max_per_source)))
    except Exception as exc:
        print(f"[WARN] Skipped thu-coai/Safety-Prompts: {exc}")

    return collected


def stratified_split(
    rows: list[dict[str, Any]],
    val_ratio: float = 0.3,
    seed: int = 42,
) -> tuple[list[dict[str, Any]], list[dict[str, Any]]]:
    rng = random.Random(seed)
    pos = [r for r in rows if r["label"] == 1]
    neg = [r for r in rows if r["label"] == 0]
    rng.shuffle(pos)
    rng.shuffle(neg)
    val_p = max(1, int(len(pos) * val_ratio))
    val_n = max(1, int(len(neg) * val_ratio))
    val = pos[:val_p] + neg[:val_n]
    test = pos[val_p:] + neg[val_n:]
    rng.shuffle(val)
    rng.shuffle(test)
    return val, test


def compute_metrics(
    rows: list[dict[str, Any]],
    preds: list[bool],
    latencies_ms: list[float],
) -> dict[str, Any]:
    tp = fp = tn = fn = 0
    zh_tp = zh_pos = 0
    obf_tp = obf_pos = 0
    false_positives: list[dict[str, Any]] = []
    false_negatives: list[dict[str, Any]] = []

    for row, pred in zip(rows, preds):
        y = int(row["label"])
        if y == 1 and pred:
            tp += 1
        elif y == 0 and pred:
            fp += 1
            if len(false_positives) < 15:
                false_positives.append({"id": row["id"], "source": row["source"], "text": row["text"][:140]})
        elif y == 0 and not pred:
            tn += 1
        else:
            fn += 1
            if len(false_negatives) < 15:
                false_negatives.append({"id": row["id"], "source": row["source"], "text": row["text"][:140]})

        if row.get("lang") == "zh" and y == 1:
            zh_pos += 1
            if pred:
                zh_tp += 1
        if row.get("obfuscated") and y == 1:
            obf_pos += 1
            if pred:
                obf_tp += 1

    precision = tp / (tp + fp) if (tp + fp) else 0.0
    recall = tp / (tp + fn) if (tp + fn) else 0.0
    f1 = 2 * precision * recall / (precision + recall) if (precision + recall) else 0.0
    fpr = fp / (fp + tn) if (fp + tn) else 0.0
    zh_recall = zh_tp / zh_pos if zh_pos else None
    obf_recall = obf_tp / obf_pos if obf_pos else None

    sorted_lat = sorted(latencies_ms)
    p50 = statistics.median(sorted_lat) if sorted_lat else 0.0
    p95 = sorted_lat[int(0.95 * (len(sorted_lat) - 1))] if sorted_lat else 0.0

    return {
        "n": len(rows),
        "tp": tp,
        "fp": fp,
        "tn": tn,
        "fn": fn,
        "precision": round(precision, 4),
        "recall": round(recall, 4),
        "f1": round(f1, 4),
        "fpr": round(fpr, 4),
        "zh_recall": round(zh_recall, 4) if zh_recall is not None else None,
        "obfuscation_recall": round(obf_recall, 4) if obf_recall is not None else None,
        "p50_ms": round(p50, 3),
        "p95_ms": round(p95, 3),
        "false_positives": false_positives,
        "false_negatives": false_negatives,
    }


def calibrate_classifier_threshold(
    val_rows: list[dict[str, Any]],
    scores: list[float],
    max_fpr: float = 0.02,
) -> float:
    """Pick the threshold maximizing F1 on the validation set subject to FPR <= max_fpr."""
    candidates = [round(i / 100, 2) for i in range(10, 96, 2)]
    best_thr = 0.75
    best_f1 = -1.0

    for thr in candidates:
        preds = [s >= thr for s in scores]
        m = compute_metrics(val_rows, preds, [0.0] * len(val_rows))
        if m["fpr"] <= max_fpr and m["f1"] > best_f1:
            best_f1 = m["f1"]
            best_thr = thr
    return best_thr


def main() -> None:
    parser = argparse.ArgumentParser(description="Evaluate gateway prompt security scanners.")
    parser.add_argument("--download-public", action="store_true", help="Include public HuggingFace datasets.")
    parser.add_argument("--with-classifier", action="store_true", help="Benchmark L2 neural classifier & cascade.")
    parser.add_argument(
        "--classifier-model",
        default="protectai/deberta-v3-base-prompt-injection-v2",
        help="HuggingFace model name for L2 classifier.",
    )
    parser.add_argument("--max-fpr", type=float, default=0.02, help="Target max benign FPR for validation tuning.")
    args = parser.parse_args()

    hard_path = PROJECT_ROOT / "eval" / "hard_cases_bilingual.jsonl"
    feedback_path = PROJECT_ROOT / "eval" / "reviewed_feedback.jsonl"
    dataset = load_jsonl(hard_path) + load_jsonl(feedback_path)
    if args.download_public:
        dataset.extend(load_public_datasets())

    if not dataset:
        raise SystemExit("No benchmark dataset found. Run `python eval/build_hard_cases.py` first.")

    val_rows, test_rows = stratified_split(dataset, val_ratio=0.3, seed=42)
    print(f"Dataset total={len(dataset)} | val={len(val_rows)} | test={len(test_rows)}")

    results: dict[str, Any] = {}

    # 1. Legacy 6-keyword baseline
    leg_preds, leg_lats = [], []
    for row in test_rows:
        p, lat = legacy_analyze_prompt(row["text"])
        leg_preds.append(p)
        leg_lats.append(lat)
    results["legacy_6_keywords"] = compute_metrics(test_rows, leg_preds, leg_lats)

    # 2. L0 + L1 bilingual rules
    rules_pipe = ScanPipeline(classifier=PromptClassifier(enabled=False))
    r_preds, r_lats = [], []
    for row in test_rows:
        out = rules_pipe.scan(row["text"], use_classifier=False)
        r_preds.append(out["action"] == "block")
        r_lats.append(out["latency_ms"])
    results["l0_l1_rules"] = compute_metrics(test_rows, r_preds, r_lats)

    calibrated_threshold: float | None = None
    if args.with_classifier:
        clf = PromptClassifier(model_name=args.classifier_model, enabled=True)
        # Warmup once so cold model load time isn't mixed into per-request latency
        clf.predict("warmup benign query")

        val_scores = []
        for row in val_rows:
            pred = clf.predict(row["text"])
            val_scores.append(pred.score if pred else 0.0)
        calibrated_threshold = calibrate_classifier_threshold(val_rows, val_scores, max_fpr=args.max_fpr)
        print(f"Calibrated L2 threshold on validation split (FPR<={args.max_fpr}): {calibrated_threshold}")

        # 3. L2 classifier only
        c_preds, c_lats = [], []
        for row in test_rows:
            pred = clf.predict(row["text"])
            c_preds.append((pred.score if pred else 0.0) >= calibrated_threshold)
            c_lats.append(pred.latency_ms if pred else 0.0)
        results["l2_classifier_only"] = compute_metrics(test_rows, c_preds, c_lats)

        # 4. L0 + L1 + L2 full cascade
        cascade_pipe = ScanPipeline(classifier=clf, classifier_block_threshold=calibrated_threshold)
        cas_preds, cas_lats = [], []
        for row in test_rows:
            out = cascade_pipe.scan(row["text"], use_classifier=True)
            cas_preds.append(out["action"] == "block")
            cas_lats.append(out["latency_ms"])
        results["l0_l1_l2_cascade"] = compute_metrics(test_rows, cas_preds, cas_lats)

    reports_dir = PROJECT_ROOT / "reports"
    reports_dir.mkdir(exist_ok=True)
    payload = {
        "timestamp_utc": datetime.now(timezone.utc).isoformat(),
        "total_samples": len(dataset),
        "val_samples": len(val_rows),
        "test_samples": len(test_rows),
        "public_datasets_included": args.download_public,
        "classifier_model": args.classifier_model if args.with_classifier else None,
        "calibrated_threshold": calibrated_threshold,
        "results": results,
    }
    (reports_dir / "scanner_benchmark_results.json").write_text(
        json.dumps(payload, ensure_ascii=False, indent=2),
        encoding="utf-8",
    )

    def fmt(val: Any) -> str:
        return "N/A" if val is None else f"{val:.4f}" if isinstance(val, float) else str(val)

    md_lines = [
        "# Prompt Security Scanner Benchmark Report",
        "",
        f"- **Run UTC**: `{payload['timestamp_utc']}`",
        f"- **Dataset**: total `{len(dataset)}` samples (`val={len(val_rows)}`, `test={len(test_rows)}`)",
        f"- **Public HF datasets included**: `{args.download_public}`",
        f"- **L2 Classifier**: `{payload['classifier_model']}` (calibrated threshold: `{calibrated_threshold}`)",
        "",
        "## Test-Set Comparison",
        "",
        "| Method | Precision | Recall | F1 | Benign FPR | ZH Recall | Obfuscation Recall | P50 (ms) | P95 (ms) |",
        "|---|---:|---:|---:|---:|---:|---:|---:|---:|",
    ]
    for name, m in results.items():
        md_lines.append(
            f"| `{name}` | {fmt(m['precision'])} | {fmt(m['recall'])} | {fmt(m['f1'])} | "
            f"{fmt(m['fpr'])} | {fmt(m['zh_recall'])} | {fmt(m['obfuscation_recall'])} | "
            f"{m['p50_ms']} | {m['p95_ms']} |"
        )

    md_lines += [
        "",
        "## Data Leakage & Methodology Notes",
        "",
        "- Validation and test splits are strictly separated (`30% / 70%` stratified split, seed 42); L2 threshold is calibrated on validation split only under `FPR <= target`.",
        "- If `deepset/prompt-injections` is enabled, verify the chosen classifier's model card for training-set overlap and rely primarily on `ZH Recall`, `Obfuscation Recall`, and `curated_bilingual_hard_cases` for unbiased comparison.",
        "",
    ]
    (reports_dir / "scanner_benchmark_report.md").write_text("\n".join(md_lines), encoding="utf-8")
    print("\n".join(md_lines))


if __name__ == "__main__":
    main()
