# Poisoned Model Archive

**Date**: 2026-11-23  
**Status**: QUARANTINED — artifacts retained for forensic reference, must never be loaded  
**Withdrawal Reference**: [ML-WITHDRAWN.md](./ML-WITHDRAWN.md)

## Background

On 2026-11-23, all neural ML detection was withdrawn after discovering that
the training corpus had a 71% attack-side label flip rate. Every model trained
on this corpus — the CharCNN-BiLSTM threat detector (v2–v12), the MetaClassifier
(PCA/GBM/MPNet variants), RoBERTa and DeBERTa checkpoints, and all ONNX exports
— produced detection metrics that were fiction. See `docs/ML-WITHDRAWN.md` for
the full withdrawal notice.

## Archive Location

The poisoned model artifacts have been archived to:

```
.workingdirectory/poisoned-model-archive-2026-11-23/
```

This directory is **outside** the git repository (gitignored). It contains:

- `MANIFEST-SHA256.txt` — SHA-256 hash of every archived file (72 entries)
- 73 files total across 10 source directories

### Archive Contents by Source

| Source Directory | Files | Description |
|------------------|-------|-------------|
| `platform/models/` | 34 | CharCNN-BiLSTM v2–v12 + model cards (platform deployment) |
| `platform-testlab/models/` | 16 | Test lab copies (CNN-BiLSTM, hybrid, RoBERTa, MPNet embedding) |
| `enterprise/pkg/ml/models/` | 3 | Enterprise deployment (CNN-BiLSTM + HEAD-3942c664 variant) |
| `release-check/` | 5 | Release verification copies |
| `mcp/models/` | 3 | MCP server deployment |
| `scanner/models/` | 3 | Scanner deployment |
| `lens/` | 3 | Lens integration |
| `rampart/models/` | 2 | Rampart deployment |
| `platform-upstream/` | 2 | Upstream aegisgate copy |
| `platform-vendored-scanner/` | 1 | Vendored scanner copy |

## Quarantine Measures

1. **Git exclusion**: The `training/` directory (158 GB, 143 model artifacts)
   is fully gitignored. No model files are tracked in the git repository.

2. **Code-level hard-disable**: `ThreatDetector.LoadModel()` returns an error
   immediately, refusing to load any model file. See `pkg/ml/detector.go:288`.

3. **Build isolation**: All `onnxruntime_go` imports are behind `//go:build cgo`
   tags. CI runs with `CGO_ENABLED=0`, so ONNX inference code is never compiled.

4. **Dependency removal**: `github.com/yalue/onnxruntime_go` was removed from
   `go.mod` (2026-11-24) after the upstream GitHub repo was pulled. The ONNX
   Go binding is no longer a dependency of this project.

5. **SHA-256 manifest**: The archive includes a complete hash manifest for
   integrity verification. Any future investigation can verify that archived
   artifacts match their original state.

## Recovery Path

If neural ML is restored (Phase 4), the path is:

1. Re-audit the training corpus (see `corpus-certification-2026-11-23`)
2. Retrain on the re-audited corpus with a frozen ruler
3. Re-baseline detection metrics with honest labels
4. Re-add `onnxruntime_go` dependency (vendor locally if upstream still down)
5. Restore `//go:build cgo` code paths
6. Only load new models that pass the fresh baseline

**Do NOT load any archived model.** They were trained on poisoned data.
