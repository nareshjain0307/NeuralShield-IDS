# NeuralShield IDS — Real-time ML Intrusion Detection System

Unique IDS engine with an integrated React frontend. It can analyze **live traffic** and **offline PCAP files**, then score anomalies with an ensemble ML detector, optional sequence model, threat-intel enrichment, and explainability-style alert reasoning.

## Current State

This is a functional MVP, not a production-ready NIDS yet.

### What is working now
- FastAPI backend with REST API + WebSocket broadcasting.
- React frontend serving at `http://localhost:3000`.
- Offline PCAP upload and analysis: `/api/v1/analysis/pcap/upload`.
- Detection endpoint accepting feature vectors: `/api/v1/detect`.
- Health, status, model status, settings, and alerts endpoints.
- Auto-initialization with synthetic training data when no saved model artifacts exist.
- Live dashboard with traffic rate charts, recent alerts, and live traffic table.
- Frontend settings page for VirusTotal, AbuseIPDB, interface, and auto-block.
- Navigation between Dashboard, Alerts, Models, PCAP, and Settings.
- Live dashboard with traffic rate charts, recent alerts, and live traffic table.
- Frontend settings page for VirusTotal, AbuseIPDB, interface, and auto-block.
- Navigation between Dashboard, Alerts, Models, PCAP, and Settings.

### What is not fully working yet
- Live interface capture is implemented with Scapy, but typically requires root/NET_RAW/NET_ADMIN and a valid capture interface on the host.
- Sequence/LSTM path is TF-optional in code; full TF model training/inference is inactive in the current tested environment.
- Threat-intel enrichment needs real API keys.
- Auth/scoping is scaffolded, not enforced.

## Architecture

Backend:
- Entry: `backend/app/main.py`
- Routes: `backend/app/api/routes.py`
- Capture/Inference Engine: `backend/app/services/packet_capture.py`
- Offline PCAP Analyzer: `backend/app/services/pcap_analyzer.py`
- Feature Extraction: `backend/app/ml/feature_extractor.py`
- Anomaly Detection: `backend/app/ml/anomaly_detector.py` — Isolation Forest + PCA + statistical ensemble; XGBoost path is optional.
- Sequence Model: `backend/app/ml/sequence_model.py` — LSTM attention autoencoder; TensorFlow optional.
- Explainer: `backend/app/ml/explainer.py` — rule-based risk factors + optional SHAP integration.
- Threat Intel: `backend/app/ml/threat_intel.py` — AbuseIPDB / VirusTotal clients.

Frontend:
- App shell: `frontend/src/App.tsx`
- Pages: `frontend/src/pages/Dashboard.tsx`, `Alerts.tsx`, `Models.tsx`, `PcapAnalysis.tsx`, `Settings.tsx`
- API client: `frontend/src/services/api.ts`
- State: `frontend/src/store/useIdSStore.ts`
- Realtime hook: `frontend/src/hooks/useWebSocket.ts`

Data flow:
- Live path: interface → Scapy sniffer → feature extraction → anomaly detector → optional sequence model → alerts/packets → WebSocket → frontend.
- Offline path: `.pcap` → `rdpcap` → per-packet feature extraction → anomaly detection → alert list.

## Requirements

### To run offline PCAP analysis
- Backend Python deps from `backend/requirements.txt` installed in a venv.
- Frontend deps installed with npm.
- No special OS privileges required.

### To run live packet capture
- Linux with capture interface available.
- Run backend with privileges for packet capture:
  - `sudo setcap cap_net_raw,cap_net_admin=eip /usr/bin/python3` on some distros, or run with sudo for testing.
- Valid `INTERFACE` in config, e.g., `eth0`, `wlan0`.

### To enable full ML sequence detection
- TensorFlow installed in the backend environment.
- Trained sequence model artifacts under `data/models/sequence`.

### To enable threat intel enrichment
- `ABUSEIPDB_API_KEY` and/or `VIRUSTOTAL_API_KEY` set.
- Outbound HTTPS access from backend.

## Setup

```bash
cd /home/xploit/Desktop/intership/ids_project
bash setup.sh
```

Backend:
```bash
python3 -m venv .venv
source .venv/bin/activate
pip install -r backend/requirements.txt
cd backend
uvicorn app.main:app --reload
```

Frontend:
```bash
cd frontend
npm install
npm run dev
```

Services:
- Backend docs: `http://127.0.0.1:8000/docs`
- Frontend: `http://localhost:3000`
- WebSocket: `ws://127.0.0.1:8000/api/v1/ws`

## Configuration

Environment variables are defined in `backend/app/core/config.py`. Important ones:

- `INTERFACE`: network interface for live capture.
- `MODEL_PATH`: directory for model artifacts.
- `ANOMALY_THRESHOLD`, `SEQUENCE_LENGTH`, `FEATURE_COUNT`: ML knobs.
- `ABUSEIPDB_API_KEY`, `VIRUSTOTAL_API_KEY`, `ALIENVAULT_API_KEY`: threat intel.
- `SLACK_WEBHOOK_URL`, `DISCORD_WEBHOOK_URL`, `PAGERDUTY_KEY`: alert webhooks.
- `ENABLE_AUTO_BLOCK`: optional response action.
- `BACKEND_CORS_ORIGINS`: allowed frontend origins.

Runtime settings can also be updated from the frontend Settings page or via `POST /api/v1/settings`.

## Live Capture Privileges

Live packet capture requires elevated privileges. Without them, capture start will fail with `Operation not permitted` and the dashboard will show the backend `capture_error`.

Options:
- Run backend with sudo:
  - `sudo /home/xploit/Desktop/intership/ids_project/.venv/bin/python -m uvicorn app.main:app --reload`
- Or grant capabilities on some distros:
  - `sudo setcap cap_net_raw,cap_net_admin=eip /usr/bin/python3`
- Then start capture from the Dashboard or:
  - `POST /api/v1/capture/start`

## Known Limitations

- Detection is currently best-effort without labeled ground truth.
- Synthetic bootstrap data improves robustness but is not a substitute for labeled network data.
- Without TF installed, sequence anomalies are skipped.
- Large PCAP uploads are capped at 200 MB.
- Live capture needs elevated privileges; behavior varies by host.

## Troubleshooting

- Backend import errors: ensure `.venv` is active and requirements installed.
- Frontend port conflict: change Vite port in `frontend/vite.config.ts`.
- Docs/site reachable but `/capture/start` has no packets: check interface name, promiscuous mode, and privileges.
- Model loading fails on first run: app falls back to synthetic training automatically.

## Roadmap

- Add navigation bar improvements and richer live traffic replay.
- Add labeled dataset import and supervised retraining flow.
- Add configurable alert webhooks and response actions.
- Add user auth and multi-tenant workspace support.
- Add model benchmarking against public IDS datasets.

---

<div align="center">
  <b>Made by Naresh Jain</b>
</div>
