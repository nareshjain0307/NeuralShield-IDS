# 🛡️ NeuralShield IDS — Real-time ML Intrusion Detection System

> A full-stack **Network Intrusion Detection System** with an integrated React dashboard. Analyze **live traffic** and **offline PCAP files**, score anomalies with an ensemble ML detector, optional LSTM sequence model, threat-intel enrichment, and explainability-style alert reasoning.

[![Python](https://img.shields.io/badge/Python-3.9%2B-blue.svg)](https://www.python.org/)
[![FastAPI](https://img.shields.io/badge/FastAPI-0.100%2B-009688.svg)](https://fastapi.tiangolo.com/)
[![React](https://img.shields.io/badge/React-18%2B-61DAFB.svg)](https://react.dev/)
[![License](https://img.shields.io/badge/license-MIT-green.svg)](#-license)

---

## 📋 Table of Contents

- [Overview](#-overview)
- [Features](#-features)
- [Architecture](#-architecture)
- [Project Structure](#-project-structure)
- [Requirements](#-requirements)
- [Installation & Setup](#-installation--setup)
- [Configuration](#-configuration)
- [Live Capture Privileges](#-live-capture-privileges)
- [API Endpoints](#-api-endpoints)
- [Known Limitations](#-known-limitations)
- [Troubleshooting](#-troubleshooting)
- [Roadmap](#-roadmap)
- [License](#-license)

---

## 🔍 Overview

Network intrusions are growing in sophistication. NeuralShield IDS provides a **real-time, ML-powered detection engine** that fuses multiple analysis layers into actionable, explainable alerts:

1. **Ensemble Anomaly Detection** — Isolation Forest + PCA + statistical ensemble scoring on extracted packet features.
2. **Sequence Analysis** *(optional)* — LSTM attention autoencoder for temporal pattern detection (requires TensorFlow).
3. **Threat Intelligence Enrichment** — AbuseIPDB, VirusTotal, and AlienVault OTX lookups for IP reputation scoring.
4. **Explainability** — Rule-based risk factors + optional SHAP integration for alert reasoning.

The system exposes a **React dashboard** with real-time WebSocket updates and a **FastAPI REST API** for programmatic access.

---

## ✨ Features

- ✅ Real-time packet capture and analysis via Scapy
- ✅ Offline PCAP file upload and batch analysis
- ✅ Ensemble ML anomaly detection (Isolation Forest + PCA)
- ✅ Optional LSTM sequence model (TensorFlow)
- ✅ Threat-intel enrichment (AbuseIPDB / VirusTotal / AlienVault)
- ✅ Explainability-style alert reasoning with risk factors
- ✅ React dashboard with live traffic charts, alerts, and WebSocket updates
- ✅ Frontend settings page for API keys, interface config, and auto-block
- ✅ FastAPI backend with interactive Swagger docs
- ✅ Auto-initialization with synthetic training data on first run
- ✅ Docker support with `docker-compose`

---

## 🏗️ Architecture

### High-Level Pipeline

```
                    ┌──────────────────────────────────────┐
  Live Traffic ───► │         NeuralShield Engine           │ ◄─── PCAP Upload
                    └──────────────────────────────────────┘
                                      │
            ┌─────────────────────────┼─────────────────────────┐
            ▼                         ▼                         ▼
  ┌──────────────────┐    ┌───────────────────┐    ┌────────────────────┐
  │ Feature Extractor│    │  Anomaly Detector  │    │  Sequence Model    │
  │                  │    │                    │    │  (optional)        │
  │ • Packet parsing │    │ • Isolation Forest │    │ • LSTM Autoencoder │
  │ • Flow features  │    │ • PCA ensemble     │    │ • Attention layer  │
  │ • Statistics     │    │ • Statistical      │    │ • Temporal patterns│
  └────────┬─────────┘    └────────┬───────────┘    └──────────┬─────────┘
           │                       │                           │
           └───────────────────────┼───────────────────────────┘
                                   ▼
                    ┌──────────────────────────────┐
                    │    Threat Intel Enrichment    │
                    │  AbuseIPDB · VirusTotal · OTX │
                    └──────────────┬───────────────┘
                                   ▼
                    ┌──────────────────────────────┐
                    │      Explainer / Alerts       │
                    │  Risk factors + SHAP (opt.)   │
                    └──────────────┬───────────────┘
                                   ▼
                         WebSocket + REST API
                                   ▼
                          React Dashboard
```

### Component Breakdown

| Component | Module | Responsibility |
|-----------|--------|----------------|
| `PacketCapture` | `packet_capture.py` | Live Scapy sniffer with interface management |
| `PcapAnalyzer` | `pcap_analyzer.py` | Offline `.pcap` file parsing and batch analysis |
| `FeatureExtractor` | `feature_extractor.py` | Packet → numerical feature vector conversion |
| `AnomalyDetector` | `anomaly_detector.py` | Isolation Forest + PCA + statistical ensemble |
| `SequenceModel` | `sequence_model.py` | LSTM attention autoencoder (TensorFlow, optional) |
| `Explainer` | `explainer.py` | Rule-based risk factors + optional SHAP |
| `ThreatIntel` | `threat_intel.py` | AbuseIPDB / VirusTotal / AlienVault clients |
| `API Routes` | `routes.py` | FastAPI REST + WebSocket endpoints |

### Data Flow

- **Live path:** Interface → Scapy sniffer → feature extraction → anomaly detector → optional sequence model → alerts/packets → WebSocket → React frontend.
- **Offline path:** `.pcap` → `rdpcap` → per-packet feature extraction → anomaly detection → alert list.

---

## 📁 Project Structure

```
NeuralShield-IDS/
├── backend/
│   ├── app/
│   │   ├── api/
│   │   │   └── routes.py             # FastAPI REST + WebSocket endpoints
│   │   ├── core/
│   │   │   ├── config.py             # Environment-based configuration
│   │   │   ├── database.py           # DB setup (scaffolded)
│   │   │   ├── logging.py            # Structured logging
│   │   │   └── security.py           # Auth scaffolding
│   │   ├── ml/
│   │   │   ├── anomaly_detector.py   # Isolation Forest + PCA ensemble
│   │   │   ├── explainer.py          # Risk factors + SHAP
│   │   │   ├── feature_extractor.py  # Packet → feature vectors
│   │   │   ├── sequence_model.py     # LSTM autoencoder (optional)
│   │   │   └── threat_intel.py       # IP reputation clients
│   │   ├── services/
│   │   │   ├── packet_capture.py     # Live Scapy capture engine
│   │   │   └── pcap_analyzer.py      # Offline PCAP analysis
│   │   └── main.py                   # FastAPI app entry point
│   └── requirements.txt
├── frontend/
│   ├── src/
│   │   ├── pages/
│   │   │   ├── Dashboard.tsx         # Live traffic + charts
│   │   │   ├── Alerts.tsx            # Alert viewer
│   │   │   ├── Models.tsx            # Model status
│   │   │   ├── PcapAnalysis.tsx      # PCAP upload + results
│   │   │   └── Settings.tsx          # Configuration UI
│   │   ├── hooks/useWebSocket.ts     # Real-time WebSocket hook
│   │   ├── services/api.ts           # API client
│   │   ├── store/useIdSStore.ts      # Zustand state management
│   │   └── App.tsx                   # App shell + routing
│   └── package.json
├── data/models/                      # Trained model artifacts (auto-generated)
├── docker/
│   ├── backend.Dockerfile
│   └── frontend.Dockerfile
├── docker-compose.yml
├── setup.sh
├── LICENSE
└── README.md
```

---

## 📦 Requirements

### To run offline PCAP analysis
- Python 3.9+ with deps from `backend/requirements.txt`
- Node.js 18+ with npm for the frontend
- No special OS privileges required

### To run live packet capture
- Linux with a capture interface available
- Elevated privileges for packet capture (see [Live Capture Privileges](#-live-capture-privileges))
- Valid `INTERFACE` in config (e.g., `eth0`, `wlan0`)

### To enable sequence detection *(optional)*
- TensorFlow installed in the backend environment
- Trained sequence model artifacts under `data/models/sequence`

### To enable threat intel enrichment *(optional)*
- `ABUSEIPDB_API_KEY` and/or `VIRUSTOTAL_API_KEY` environment variables set
- Outbound HTTPS access from backend

---

## ⚙️ Installation & Setup

### Backend

```bash
# 1. Clone the repository
git clone https://github.com/nareshjain0307/NeuralShield-IDS.git
cd NeuralShield-IDS

# 2. Create and activate a virtual environment
python3 -m venv .venv
source .venv/bin/activate          # Windows: .venv\Scripts\activate

# 3. Install dependencies
pip install -r backend/requirements.txt

# 4. Start the backend
cd backend
uvicorn app.main:app --reload
```

### Frontend

```bash
cd frontend
npm install
npm run dev
```

### Services

| Service | URL |
|---------|-----|
| Backend API docs | `http://127.0.0.1:8000/docs` |
| Frontend dashboard | `http://localhost:3000` |
| WebSocket | `ws://127.0.0.1:8000/api/v1/ws` |

### Docker *(alternative)*

```bash
docker-compose up --build
```

---

## 🔧 Configuration

Environment variables are defined in `backend/app/core/config.py`:

| Variable | Description |
|----------|-------------|
| `INTERFACE` | Network interface for live capture (e.g., `eth0`) |
| `MODEL_PATH` | Directory for model artifacts |
| `ANOMALY_THRESHOLD` | Anomaly score cutoff |
| `SEQUENCE_LENGTH` | Sequence model window size |
| `FEATURE_COUNT` | Number of extracted features |
| `ABUSEIPDB_API_KEY` | AbuseIPDB threat intel key |
| `VIRUSTOTAL_API_KEY` | VirusTotal threat intel key |
| `ALIENVAULT_API_KEY` | AlienVault OTX key |
| `SLACK_WEBHOOK_URL` | Slack alert webhook |
| `DISCORD_WEBHOOK_URL` | Discord alert webhook |
| `PAGERDUTY_KEY` | PagerDuty integration key |
| `ENABLE_AUTO_BLOCK` | Enable automatic IP blocking |
| `BACKEND_CORS_ORIGINS` | Allowed frontend origins |

> Runtime settings can also be updated from the frontend **Settings** page or via `POST /api/v1/settings`.

---

## 🔐 Live Capture Privileges

Live packet capture requires elevated privileges. Without them, capture start will fail with `Operation not permitted`.

**Option 1 — Run with sudo:**
```bash
sudo .venv/bin/python -m uvicorn app.main:app --reload
```

**Option 2 — Grant capabilities:**
```bash
sudo setcap cap_net_raw,cap_net_admin=eip /usr/bin/python3
```

Then start capture from the Dashboard or via:
```bash
curl -X POST http://127.0.0.1:8000/api/v1/capture/start
```

---

## 📡 API Endpoints

| Method | Endpoint | Description |
|--------|----------|-------------|
| `GET` | `/api/v1/health` | Health check |
| `GET` | `/api/v1/status` | System status |
| `GET` | `/api/v1/alerts` | Fetch recent alerts |
| `GET` | `/api/v1/models/status` | Model loading status |
| `POST` | `/api/v1/detect` | Submit feature vector for detection |
| `POST` | `/api/v1/capture/start` | Start live packet capture |
| `POST` | `/api/v1/capture/stop` | Stop live packet capture |
| `POST` | `/api/v1/analysis/pcap/upload` | Upload and analyze a PCAP file |
| `GET/POST` | `/api/v1/settings` | View / update runtime settings |
| `WS` | `/api/v1/ws` | WebSocket for real-time updates |

> Full interactive API documentation available at `http://127.0.0.1:8000/docs`.

---

## ⚠️ Known Limitations

- Detection is currently best-effort without labeled ground truth.
- Synthetic bootstrap data improves robustness but is not a substitute for labeled network data.
- Without TensorFlow installed, sequence anomalies are skipped.
- Large PCAP uploads are capped at **200 MB**.
- Live capture needs elevated privileges; behavior varies by host.
- Auth/scoping is scaffolded, not enforced.

---

## 🔧 Troubleshooting

| Problem | Solution |
|---------|----------|
| Backend import errors | Ensure `.venv` is active and requirements are installed |
| Frontend port conflict | Change Vite port in `frontend/vite.config.ts` |
| `/capture/start` returns no packets | Check interface name, promiscuous mode, and privileges |
| Model loading fails on first run | App falls back to synthetic training automatically |

---

## 🗺️ Roadmap

- 🔲 Navigation bar improvements and richer live traffic replay
- 🔲 Labeled dataset import and supervised retraining flow
- 🔲 Configurable alert webhooks and response actions
- 🔲 User auth and multi-tenant workspace support
- 🔲 Model benchmarking against public IDS datasets (CICIDS, NSL-KDD)

---

## 📄 License

This project is provided for educational purposes. See `LICENSE` for details.

---

<p align="center">Built with Python · FastAPI · React · Scapy · scikit-learn</p>

---

<div align="center">
  <b>Made by Naresh Jain</b>
</div>
