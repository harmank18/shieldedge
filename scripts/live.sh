#!/bin/bash
# Opens ShieldEdge Live on this computer: ./scripts/live.sh, then http://localhost:8095
set -e
cd "$(dirname "$0")/.."
PY=venv/bin/python; [ -x "$PY" ] || PY=python3
"$PY" models/export_sms_mobile.py --live
echo "ShieldEdge Live: http://localhost:${PORT:-8095}  (Ctrl+C stops it)"
exec "$PY" -m http.server "${PORT:-8095}" --bind 127.0.0.1 --directory live
