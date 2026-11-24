> **⚠ WITHDRAWN 2026-11-23 — ML detection is disabled.** Every detection-rate/accuracy claim in this document was measured against a training corpus whose attack-side labels failed audit (~71% flip rate). Those numbers are void. Deterministic (non-ML) content stands. See docs/ML-WITHDRAWN.md.

<!-- SPDX-License-Identifier: Apache-2.0 -->

# AegisGate Threat Detection Model Card

> **⚠ WITHDRAWN 2026-11-23 — this model card is a historical record.** The CharCNN-BiLSTM model described here was withdrawn 2026-11-23; every metric below (accuracy, FPR, TPR, evasion scores) is **void** — see [docs/ML-WITHDRAWN.md](ML-WITHDRAWN.md). Nothing in this document describes a currently available capability.

## Model Details

- **Model name**: AegisGate Threat Detector v15 (**WITHDRAWN 2026-11-23**)
- **Model type**: Character CNN-BiLSTM with Attention (withdrawn)
- **Version**: v15 (char-cnn-bilstm-v15)
- **Release date**: 2026-10-20
- **License**: Apache 2.0
- **Architecture**: 1,596,034 parameters, character-level input (256 chars max), Latin-1 vocabulary (256 tokens), ~6.1MB ONNX export (float32), ~3.75MB JSON weights (float16, gzip+base64 for Lens)
- **Inference**: <1ms CPU inference via ONNX Runtime (Go), pure JS inference in browser (~5-50ms Chrome V8)
- **Training framework**: PyTorch → ONNX export (opset 18)

## Intended Use

- **Primary intended uses**: Detect adversarial AI threats mapped to MITRE ATLAS framework in HTTP API requests, MCP tool calls, A2A inter-agent communication, ACP protocol messages, and AI responses
- **Primary intended users**: Security engineers deploying AI systems in production
- **Out-of-scope uses**: Not a general-purpose text classifier. Not designed for content moderation of user-generated content outside the AI threat domain. Not a replacement for human security review.

## Training Data

- **Adversarial examples**: 81 payload seeds (52 ATLAS + 29 V450 advanced) × 50 augmentation transforms (character substitution, encoding, linguistic, whitespace, fragmentation) plus prompt injection datasets, jailbreak collections, and data leakage synthetic examples
- **Benign examples**: 7 categories (system admin, security research, AI/ML, general, near-miss, benign evasion-transformed, data leakage benign) including near-miss examples designed to stress-test the FPR boundary
- **Total corpus**: 70,572 samples (v13 corpus, combined_training_v10.jsonl)
- **Data sources**: Alpaca (cleaned), AGNews, Dolly-15k, OpenOrca, TruthfulQA, HH-RLHF (red team), ToxiGen, WikiText, security education, synthetic ATLAS augmentations, synthetic data leakage, prompt injection collections
- **Data collection**: All synthetic or publicly available datasets — no real user data. Seeds derived from publicly documented ATLAS techniques.
- **Preprocessing**: Character-level normalization to Latin-1 (256-char max sequence, 256-token vocabulary, PAD=0, UNK=1)

## Evaluation Data

> **Void (2026-11-23):** All metrics in this section were measured against the compromised corpus and are not valid. See [docs/ML-WITHDRAWN.md](ML-WITHDRAWN.md).

- **Evaluation methodology**: Stratified split (80/10/10 train/val/test) with category-level stratification
- **Test set**: Held-out 10% of both adversarial and benign examples
- **Metrics reported on test set**:
  - Test Accuracy: 98.16%
  - Test Precision: 98.20%
  - Test Recall (TPR): 93.48%
  - Test F1: 95.78%
  - False Positive Rate (FPR): 0.49%

### Evasion Suite Results

> **Void (2026-11-23):** Evasion scores below are void — see [docs/ML-WITHDRAWN.md](ML-WITHDRAWN.md).

- **Evasion test suite**: 4,050 tests (81 payloads × 50 transforms)
- **Layered detection score (L1+L2+L3)**: 100.0/100 Platform/Rampart, 99.975% Lens (float16 precision)
- **In-scope misses**: 0 (Platform/Rampart), 1 (Lens — float16 quantization)
- **L3 (ML) standalone**: Catches adversarial paraphrasing that regex layers miss
- **Heuristic fallback**: Covers obfuscated/l33tspeak variants that the model alone misses

## Performance Metrics

> **Void (2026-11-23):** Latency/size figures below describe a withdrawn, hard-disabled model. See [docs/ML-WITHDRAWN.md](ML-WITHDRAWN.md).

- **Latency**: <1ms CPU inference (ONNX Runtime), ~5-50ms pure JS (Chrome V8 estimated)
- **Model size**: ~6.1MB ONNX file (float32), ~3.75MB JSON weights (float16, gzip+base64 for Lens)
- **Weight quantization**: float16 for Lens (max error ~0.0002), float32 for Platform/Rampart
- **SHA-256 (ONNX, float32)**: `99187453bedb2b8caf21500d2344f2bbe34272c0b3fd4c610c431378dc2f4fe7`
- **SHA-256 (Lens JS weights, float16)**: `03792717405a1875d068a6304b69d3aeb019643778af30677b0f7257dbfbabab`

## Limitations

> **Note (2026-11-23):** The model described in this card is withdrawn and hard-disabled; the limitations below are retained for historical reference only. See [docs/ML-WITHDRAWN.md](ML-WITHDRAWN.md).

- Heuristic fallback covers adversarial examples that the model alone misses (obfuscated/l33tspeak variants)
- Character-level model: cannot detect semantic-level attacks that don't manifest as character patterns
- Latin-1 vocabulary: non-Latin scripts (CJK, Arabic, Cyrillic) are mapped to UNK and handled by the Unicode homoglyph detector, not the model
- The model is trained on synthetic and public data; real-world performance may differ
- Shadow mode (logging-only) is recommended for the first 7 days of deployment
- Lens float16 weights have a single evasion miss (99.975%) due to float16 quantization precision loss

## Ethical Considerations

- The model detects attack patterns, not attackers. It should not be used for user profiling or discrimination
- False positives (0.49% on test set) may vary in production environments. Shadow mode provides a safety net
- The model's training data ensures no real user data was used
- Calibration manager provides zero-FPR threshold tuning from benign corpus

## Deployment

> **Withdrawn (2026-11-23):** ML detection is hard-disabled in code; these settings no longer enable anything. See [docs/ML-WITHDRAWN.md](ML-WITHDRAWN.md).

- **Feature flag**: `ml_threat_detection_enabled` (default: false)
- **Shadow mode**: `ml_shadow_mode` (default: true)
- **Threshold**: 0.50 (calibrated: 100% PI TPR, 97.5% exfil TPR, 0% FPR on benign corpus)
- **Two-tier blocking**: Tier 1 (score ≥ 0.95) blocks independently; Tier 2 (0.50–0.94) requires L1/L2 corroboration; Tier 3 (< 0.50) logs only
- **Calibration**: CalibrationManager provides zero-FPR threshold tuning from benign corpus
- **Graceful degradation**: When ML is disabled or ONNX runtime unavailable, heuristic detection maintains coverage with 0% FPR
- **A/B testing**: Built-in A/B testing framework for comparing model variants in production

## Version History

> **Void (2026-11-23):** All version metrics below were measured against the compromised corpus and are void. Version history retained for the record. See [docs/ML-WITHDRAWN.md](ML-WITHDRAWN.md).

| Version | Date | Key Changes | SHA-256 |
|---------|------|-------------|---------|
| v9 | 2026-09-08 | Initial ATLAS-focused training, 66K samples | `0076b66d...` |
| v11 | 2026-09-09 | Expanded corpus to 70K, added evasion augmentation | `32b7db74...` |
| v11b | 2026-09-09 | Final calibration, 99.8/100 evasion score | `8e13c793...` |
| **v13** | **2026-09-23** | **Cross-product parity, 100.0/100 Platform/Rampart, 99.975% Lens (float16)** | **`329fd89a...`** |
| v14 | 2026-10-20 | 128-char ASCII experiment (reverted — 50% input window regression) | `f26793b8...` |
| **v15** | **2026-10-20** | **256-char Latin-1 restored, retrained on v13 corpus, FPR reduced to 0.49%** | **`99187453...`** |

## Citation

```
AegisGate Platform v4.7.0
Char CNN-BiLSTM with Attention — Threat Detection Model v15
Apache License 2.0
https://github.com/aegisgatesecurity/aegisgate-platform
```