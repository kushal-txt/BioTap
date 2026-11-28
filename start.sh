#!/usr/bin/env bash
# BioTap Local Server Launcher
cd "$(dirname "$0")"

echo "=================================================="
echo "      BIOTAP: EMERGENCY MEDICAL NFC SYSTEM       "
echo "=================================================="
echo "Starting local server at http://localhost:8000 ..."
echo "Press Ctrl+C to stop."
echo ""

uvicorn main:app --host 0.0.0.0 --port 8000 --reload
