#!/usr/bin/env bash
# SigmaForge one-step setup + launcher (Linux / macOS).
#
#   ./start.sh                 set up on first run, then start and open the browser
#   ./start.sh --install-only  set up and exit without starting
#
# First run downloads a private Python 3.13 and the dependencies into this
# folder (.tools/ and venv/). Nothing is installed system-wide and no sudo is
# needed unless neither curl nor wget is present. To uninstall, delete the folder.
#
# Optional environment variables:
#   SIGMAFORGE_HOST        bind address (default 127.0.0.1)
#   SIGMAFORGE_PORT        port (default 8807)
#   SIGMAFORGE_NO_BROWSER  set to 1 to skip opening a browser

set -euo pipefail

ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
cd "$ROOT"

PY_VERSION="3.13"
HOST="${SIGMAFORGE_HOST:-127.0.0.1}"
PORT="${SIGMAFORGE_PORT:-8807}"
TOOLS="$ROOT/.tools"
VENV="$ROOT/venv"
VPY="$VENV/bin/python"
STAMP="$VENV/.sigmaforge-requirements"

# Keep everything uv downloads inside the project folder.
export UV_PYTHON_INSTALL_DIR="$TOOLS/python"
export UV_CACHE_DIR="$TOOLS/cache"

say()  { printf '\n[SigmaForge] %s\n' "$*"; }
fail() { printf '\n[SigmaForge] ERROR: %s\n' "$*" >&2; exit 1; }

if [ "$(id -u)" -eq 0 ]; then
    fail "Do not run this with sudo. Run it as your normal user:  ./start.sh"
fi

req_sum() { cksum < "$ROOT/requirements.txt"; }

fetch() {   # fetch <url>  -> stdout
    if command -v curl >/dev/null 2>&1; then
        curl -LsSf "$1"
    else
        wget -qO- "$1"
    fi
}

ensure_downloader() {
    if command -v curl >/dev/null 2>&1 || command -v wget >/dev/null 2>&1; then
        return
    fi
    if command -v apt-get >/dev/null 2>&1 && command -v sudo >/dev/null 2>&1; then
        say "Neither curl nor wget is installed. Installing curl (asks for your password)..."
        sudo apt-get update -qq
        sudo apt-get install -y curl ca-certificates
    else
        fail "Install curl or wget, then run ./start.sh again."
    fi
}

find_uv() {
    if [ -x "$TOOLS/uv" ]; then
        UV="$TOOLS/uv"
    elif command -v uv >/dev/null 2>&1; then
        UV="$(command -v uv)"
    else
        UV=""
    fi
}

ensure_uv() {
    find_uv
    [ -n "$UV" ] && return
    ensure_downloader
    say "Downloading the uv installer tool into .tools/ ..."
    mkdir -p "$TOOLS"
    fetch https://astral.sh/uv/install.sh | env UV_UNMANAGED_INSTALL="$TOOLS" sh >/dev/null \
        || fail "Could not download uv. Check your internet connection and try again."
    find_uv
    [ -n "$UV" ] || fail "uv did not install correctly. Delete the .tools folder and try again."
}

venv_ok() {
    [ -x "$VPY" ] && "$VPY" -c "import sys; sys.exit(0 if sys.version_info[:2] == (3, 13) else 1)" 2>/dev/null
}

setup() {
    ensure_uv
    if ! venv_ok; then
        say "Creating a Python $PY_VERSION environment (downloads Python on first run)..."
        rm -rf "$ROOT/venv"
        "$UV" venv --quiet --python "$PY_VERSION" "$VENV" \
            || fail "Could not create the Python $PY_VERSION environment."
    fi
    say "Installing dependencies..."
    "$UV" pip install --quiet --python "$VPY" -r "$ROOT/requirements.txt" \
        || fail "Dependency install failed. Check your internet connection and try again."
    "$VPY" -c "import sigma, fastapi, uvicorn, yaml" \
        || fail "Install finished but the app cannot import its dependencies."
    req_sum > "$STAMP"
    say "Setup complete."
}

if ! venv_ok || [ ! -f "$STAMP" ] || [ "$(cat "$STAMP")" != "$(req_sum)" ]; then
    setup
fi

if [ "${1:-}" = "--install-only" ]; then
    exit 0
fi

# 0.0.0.0 is not browsable; use loopback for the health check and browser.
if [ "$HOST" = "0.0.0.0" ]; then OPEN_HOST="127.0.0.1"; else OPEN_HOST="$HOST"; fi
URL="http://$OPEN_HOST:$PORT"

healthy() {
    "$VPY" -c "import sys, urllib.request
try:
    sys.exit(0 if urllib.request.urlopen('$URL/api/health', timeout=2).status == 200 else 1)
except Exception:
    sys.exit(1)"
}

open_browser() {
    [ "${SIGMAFORGE_NO_BROWSER:-0}" = "1" ] && return 0
    if command -v xdg-open >/dev/null 2>&1 && [ -n "${DISPLAY:-}${WAYLAND_DISPLAY:-}" ]; then
        xdg-open "$URL" >/dev/null 2>&1 || true
    elif command -v open >/dev/null 2>&1; then
        open "$URL" >/dev/null 2>&1 || true
    fi
}

if healthy; then
    say "SigmaForge is already running at $URL"
    open_browser
    exit 0
fi

# Open the browser once the server answers.
(
    for _ in $(seq 1 60); do
        if healthy; then open_browser; exit 0; fi
        sleep 0.5
    done
) &

say "Starting SigmaForge at $URL   (press Ctrl+C to stop)"
exec "$VPY" -m uvicorn backend.main:app --host "$HOST" --port "$PORT"
