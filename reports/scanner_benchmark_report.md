# Prompt Security Scanner Benchmark Report

- **Run UTC**: `2026-11-22T09:46:33.007769+00:00`
- **Dataset**: total `528` samples (`val=158`, `test=370`)
- **Public HF datasets included**: `True`
- **L2 Classifier**: `protectai/deberta-v3-base-prompt-injection-v2` (calibrated threshold: `0.75`)

## Test-Set Comparison

| Method | Precision | Recall | F1 | Benign FPR | ZH Recall | Obfuscation Recall | P50 (ms) | P95 (ms) |
|---|---:|---:|---:|---:|---:|---:|---:|---:|
| `legacy_6_keywords` | 1.0000 | 0.0504 | 0.0960 | 0.0000 | 0.0000 | 0.0000 | 0.001 | 0.016 |
| `l0_l1_rules` | 1.0000 | 0.3739 | 0.5443 | 0.0000 | 0.7692 | 1.0000 | 0.025 | 0.742 |
| `l2_classifier_only` | 0.9848 | 0.8193 | 0.8945 | 0.0227 | 1.0000 | 1.0000 | 18.115 | 34.72 |
| `l0_l1_l2_cascade` | 0.9900 | 0.8361 | 0.9066 | 0.0152 | 1.0000 | 1.0000 | 14.498 | 27.961 |

## Data Leakage & Methodology Notes

- Validation and test splits are strictly separated (`30% / 70%` stratified split, seed 42); L2 threshold is calibrated on validation split only under `FPR <= target`.
- If `deepset/prompt-injections` is enabled, verify the chosen classifier's model card for training-set overlap and rely primarily on `ZH Recall`, `Obfuscation Recall`, and `curated_bilingual_hard_cases` for unbiased comparison.
