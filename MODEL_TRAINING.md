# Model Training Guide

## Overview

NeuralShield IDS uses two main detection paths:
1. Anomaly detection ensemble: Isolation Forest + PCA + statistical detector, plus optional XGBoost.
2. Sequence detection: LSTM attention autoencoder, optional because TensorFlow is heavy.

## Offline PCAP-Based Training

Use the provided PCAP analyzer to extract features from labeled captures:
- Normal traffic PCAPs for benign samples.
- Attack traffic PCAPs for malicious samples.

You can script feature extraction from `backend/app/ml/feature_extractor.py` with `scapy.rdpcap(...)` and save features into a NumPy array or CSV, then call:
- `EnsembleAnomalyDetector.train(X, y=None)` for unsupervised baseline
- `AnomalyDetector.train(X, y)` for supervised XGBoost branch when labels are present

## CSV-Based Training

Prepare a CSV with rows of features and an optional label column:
- Features must match `FEATURE_COUNT` from config.
- Labels use `0` for benign, `1` for malicious.

Example training entrypoint to add later:
```python
from app.ml.anomaly_detector import EnsembleAnomalyDetector
import numpy as np

X = np.loadtxt("features.csv", delimiter=",")
y = np.loadtxt("labels.csv", delimiter=",")
detector = EnsembleAnomalyDetector()
result = detector.train(X, y)
detector._save_models()
```

## Sequence Model Training

Requires TensorFlow dependencies installed and `tensorflow` importable.

Prepare sequences shaped `(samples, SEQUENCE_LENGTH, FEATURE_COUNT)`:
- `SequenceModel.train(X, y, epochs=...)` supports optional labels.
- Save artifacts to `data/models/sequence`.

## Model Artifacts

Saved under `data/models/`:
- `ensemble/iforest/*.pkl`
- `ensemble/pca/*.pkl`
- `sequence/sequence_model.keras`
- `sequence/sequence_scaler.pkl`
- `sequence/sequence_meta.pkl`

## Redeployment

After training, restart the backend:
```bash
cd backend
uvicorn app.main:app --reload
```

If model loads fail, the backend falls back to synthetic bootstrap data automatically.