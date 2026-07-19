#!/usr/bin/env bash
set -e
python3 -m venv .venv
source .venv/bin/activate
pip install -r backend/requirements.txt
echo "Backend ready"
echo "Optional: export ABUSEIPDB_API_KEY=... VIRUSTOTAL_API_KEY=..."
echo "Run frontend: cd frontend && npm install && npm run dev"
echo "Run backend: uvicorn backend.app.main:app --reload"