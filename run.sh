#!/usr/bin/env bash
set -euo pipefail

ROOT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
cd "$ROOT_DIR"

VENV_DIR="$ROOT_DIR/.venv"

setup_venv() {
  if [ ! -d "$VENV_DIR" ]; then
    echo "[*] Creating isolated virtual environment in $VENV_DIR (PEP 668 safe)..."
    python3 -m venv "$VENV_DIR"
  fi
  # shellcheck disable=SC1091
  source "$VENV_DIR/bin/activate"
  if ! python -c "import streamlit, yaml, requests, pytest" >/dev/null 2>&1; then
    echo "[*] Installing SecLoop dependencies inside .venv..."
    python -m pip install --quiet --upgrade pip
    python -m pip install -r requirements.txt
  fi
}

case "${1:-}" in
  --test)
    setup_venv
    pytest tests/ -v
    exit 0
    ;;
  --ai-status)
    python3 main.py --ai-status
    exit 0
    ;;
  --scan)
    shift
    python3 main.py --scan "${1:-http://127.0.0.1:8080/?xss=test&id=1&file=index.html}"
    exit 0
    ;;
  --streamlit)
    setup_venv
    streamlit run app.py
    exit 0
    ;;
esac

echo "========================================"
echo "  SecLoop - Authorized Security Lab"
echo "========================================"
echo "1. Interactive Streamlit Dashboard (PEP 668 .venv)"
echo "2. Interactive CLI Pipeline Console"
echo "3. Check Auto-Detected Local/Cloud AI Providers"
echo "4. Run Full E2E Pytest Verification"
echo ""
read -r -p "Choose option [1-4]: " mode
case "$mode" in
  1) setup_venv; streamlit run app.py ;;
  2) setup_venv; python main.py ;;
  3) python3 main.py --ai-status ;;
  4) setup_venv; pytest tests/ -v ;;
  *) echo "Invalid choice"; exit 1 ;;
esac
