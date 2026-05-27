#!/usr/bin/env bash
set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
VENV_DIR="$SCRIPT_DIR/.venv"

RED='\033[0;31m'
GREEN='\033[0;32m'
YELLOW='\033[1;33m'
NC='\033[0m'

log_info()  { echo -e "${GREEN}[*]${NC} $*"; }
log_warn()  { echo -e "${YELLOW}[!]${NC} $*"; }
log_error() { echo -e "${RED}[-]${NC} $*"; }

check_deps() {
    local missing=0

    if ! command -v java &>/dev/null; then
        log_error "Java (JRE) is required but not found."
        missing=1
    fi

    if ! command -v python3 &>/dev/null; then
        log_error "Python 3 is required but not found."
        missing=1
    fi

    if ! command -v patchelf &>/dev/null; then
        log_warn "patchelf not found. Native patching disabled. Install via: sudo apt install patchelf"
    fi

    return $missing
}

setup_venv() {
    if [ ! -d "$VENV_DIR" ]; then
        log_info "Creating virtual environment..."
        python3 -m venv "$VENV_DIR"
    fi

    source "$VENV_DIR/bin/activate"

    if ! python3 -c "import requests" &>/dev/null; then
        log_info "Installing dependencies..."
        pip install -q -r "$SCRIPT_DIR/requirements.txt"
    fi
}

main() {
    check_deps || exit 1
    setup_venv

    log_info "Running frida-non-root patcher..."
    exec python3 "$SCRIPT_DIR/patch-apk.py" "$@"
}

main "$@"
