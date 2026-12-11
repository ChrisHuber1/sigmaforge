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
# Everything downloaded is integrity-checked: the uv tool is a pinned release
# verified against the SHA-256 below, and every Python package is installed
# from requirements.lock with --require-hashes.
#
# Optional environment variables:
#   SIGMAFORGE_HOST        bind address (default 127.0.0.1)
#   SIGMAFORGE_PORT        port (default 8807)
#   SIGMAFORGE_NO_BROWSER  set to 1 to skip opening a browser

set -euo pipefail

ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
cd "$ROOT"

PY_VERSION="3.13"

# Pinned uv release and the SHA-256 of each platform archive, as published at
# https://github.com/astral-sh/uv/releases/tag/<version>. To upgrade, change the
# version and all four checksums together.
UV_VERSION="0.13.14"
UV_SHA_x86_64_unknown_linux_gnu="7102a7a85acbd33cd847451ead0b1e955ce28029e17ddb6bcc2bbc35f8fa2595"
UV_SHA_aarch64_unknown_linux_gnu="491d65a789c851fd4c05d7bcd053086bcfd0c949f4bacf80dff267da2d2b16bc"
UV_SHA_x86_64_apple_darwin="6d070845aa31c6733cc1e6e1900ffbbbfbaad6069a5a52a6ce5f745f179c9c3b"
UV_SHA_aarch64_apple_darwin="698daab0890891db80485b6f400c1952b322c651f0a2a0213ce933da91e6a368"

HOST="${SIGMAFORGE_HOST:-127.0.0.1}"
PORT="${SIGMAFORGE_PORT:-8807}"
TOOLS="$ROOT/.tools"
UV="$TOOLS/uv"
VENV="$ROOT/venv"
VPY="$VENV/bin/python"
LOCK="$ROOT/requirements.lock"
STAMP="$VENV/.sigmaforge-requirements"
PIDFILE="$TOOLS/sigmaforge.pid"

# Keep everything uv downloads inside the project folder.
export UV_PYTHON_INSTALL_DIR="$TOOLS/python"
export UV_CACHE_DIR="$TOOLS/cache"

say()  { printf '\n[SigmaForge] %s\n' "$*"; }
fail() { printf '\n[SigmaForge] ERROR: %s\n' "$*" >&2; exit 1; }

if [ "$(id -u)" -eq 0 ]; then
    fail "Do not run this with sudo. Run it as your normal user:  ./start.sh"
fi

# These two values end up in a URL and on a command line: accept only what a
# hostname/IP and a port can contain.
case "$HOST" in
    ""|*[!A-Za-z0-9.:_-]*) fail "SIGMAFORGE_HOST has invalid characters: '$HOST'" ;;
esac
case "$PORT" in
    ""|*[!0-9]*) fail "SIGMAFORGE_PORT must be a number: '$PORT'" ;;
esac
if [ "$PORT" -lt 1 ] || [ "$PORT" -gt 65535 ]; then
    fail "SIGMAFORGE_PORT must be between 1 and 65535: '$PORT'"
fi

lock_sum() { cksum < "$LOCK"; }

fetch_to() {   # fetch_to <url> <file>
    if command -v curl >/dev/null 2>&1; then
        curl -LsSf -o "$2" "$1"
    else
        wget -q -O "$2" "$1"
    fi
}

sha256_of() {
    if command -v sha256sum >/dev/null 2>&1; then
        sha256sum "$1" | cut -d' ' -f1
    elif command -v shasum >/dev/null 2>&1; then
        shasum -a 256 "$1" | cut -d' ' -f1
    else
        fail "Need sha256sum or shasum to verify downloads."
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

uv_target() {
    local os arch
    case "$(uname -s)" in
        Linux)  os="unknown-linux-gnu" ;;
        Darwin) os="apple-darwin" ;;
        *) fail "Unsupported system: $(uname -s). See 'Manual setup' in README.md." ;;
    esac
    case "$(uname -m)" in
        x86_64|amd64)  arch="x86_64" ;;
        aarch64|arm64) arch="aarch64" ;;
        *) fail "Unsupported CPU: $(uname -m). See 'Manual setup' in README.md." ;;
    esac
    printf '%s-%s' "$arch" "$os"
}

uv_ok() {
    [ -x "$UV" ] && [ "$("$UV" --version 2>/dev/null | cut -d' ' -f2)" = "$UV_VERSION" ]
}

ensure_uv() {
    uv_ok && return
    ensure_downloader
    local target var want got tmp
    target="$(uv_target)"
    var="UV_SHA_${target//-/_}"
    want="${!var}"
    tmp="$(mktemp -d "$ROOT/.uv-download.XXXXXX")"
    say "Downloading uv $UV_VERSION into .tools/ ..."
    fetch_to "https://github.com/astral-sh/uv/releases/download/$UV_VERSION/uv-$target.tar.gz" "$tmp/uv.tar.gz" \
        || { rm -rf "$tmp"; fail "Could not download uv. Check your internet connection and try again."; }
    got="$(sha256_of "$tmp/uv.tar.gz")"
    if [ "$got" != "$want" ]; then
        rm -rf "$tmp"
        fail "uv download failed its integrity check (expected $want, got $got). Nothing was installed. Try again; if it repeats, report it to your instructor."
    fi
    tar -xzf "$tmp/uv.tar.gz" -C "$tmp"
    mkdir -p "$TOOLS"
    mv -f "$tmp/uv-$target/uv" "$UV"
    chmod 755 "$UV"
    rm -rf "$tmp"
    uv_ok || fail "uv did not install correctly. Delete the .tools folder and try again."
}

venv_ok() {
    [ -x "$VPY" ] && "$VPY" -c "import sys; sys.exit(0 if sys.version_info[:2] == (3, 13) else 1)" 2>/dev/null
}

setup() {
    [ -f "$LOCK" ] || fail "requirements.lock is missing. Re-clone the repository."
    ensure_uv
    if ! venv_ok; then
        say "Creating a Python $PY_VERSION environment (downloads Python on first run)..."
        rm -rf "$ROOT/venv"
        "$UV" venv --quiet --python "$PY_VERSION" "$VENV" \
            || fail "Could not create the Python $PY_VERSION environment."
    fi
    say "Installing dependencies (hash-verified)..."
    "$UV" pip sync --quiet --require-hashes --python "$VPY" "$LOCK" \
        || fail "Dependency install failed. Check your internet connection and try again."
    "$VPY" -c "import sigma, fastapi, uvicorn, yaml" \
        || fail "Install finished but the app cannot import its dependencies."
    lock_sum > "$STAMP"
    say "Setup complete."
}

if ! venv_ok || [ ! -f "$STAMP" ] || [ "$(cat "$STAMP")" != "$(lock_sum)" ]; then
    setup
fi

if [ "${1:-}" = "--install-only" ]; then
    exit 0
fi

# 0.0.0.0 / :: are not browsable; use loopback for the health check and browser.
case "$HOST" in
    0.0.0.0|::) OPEN_HOST="127.0.0.1" ;;
    *:*)        OPEN_HOST="[$HOST]" ;;
    *)          OPEN_HOST="$HOST" ;;
esac
URL="http://$OPEN_HOST:$PORT"

# The app only answers requests whose Host header it recognises (localhost by
# default). Binding to another address means you intend to reach it by another
# name, so widen the check unless you have set it yourself.
case "$HOST" in
    127.0.0.1|localhost|::1) ;;
    *)
        if [ -z "${SIGMAFORGE_ALLOWED_HOSTS:-}" ]; then
            export SIGMAFORGE_ALLOWED_HOSTS="*"
            say "Listening on $HOST: accepting any Host header. Set SIGMAFORGE_ALLOWED_HOSTS to restrict it."
        fi
        ;;
esac

# The URL is passed as an argument, never pasted into the Python source.
healthy() {
    "$VPY" -c 'import sys, urllib.request
try:
    sys.exit(0 if urllib.request.urlopen(sys.argv[1] + "/api/health", timeout=2).status == 200 else 1)
except Exception:
    sys.exit(1)' "$URL"
}

port_in_use() {
    "$VPY" -c 'import socket, sys
try:
    socket.create_connection((sys.argv[1], int(sys.argv[2])), timeout=1).close()
except OSError:
    sys.exit(1)' "${OPEN_HOST//[\[\]]/}" "$PORT"
}

proc_args() {   # command line of a pid (Linux /proc, else ps)
    if [ -r "/proc/$1/cmdline" ]; then
        tr '\0' ' ' < "/proc/$1/cmdline"
    else
        ps -p "$1" -o args= 2>/dev/null || true
    fi
}

# True only if the pidfile names a live process of ours that is this app.
# A different program answering on the port is never treated as SigmaForge.
our_instance_running() {
    local pid
    [ -f "$PIDFILE" ] || return 1
    pid="$(cat "$PIDFILE" 2>/dev/null)"
    case "$pid" in ""|*[!0-9]*) return 1 ;; esac
    kill -0 "$pid" 2>/dev/null || return 1
    proc_args "$pid" | grep -q "backend.main:app" || return 1
    healthy
}

open_browser() {
    [ "${SIGMAFORGE_NO_BROWSER:-0}" = "1" ] && return 0
    if command -v xdg-open >/dev/null 2>&1 && [ -n "${DISPLAY:-}${WAYLAND_DISPLAY:-}" ]; then
        xdg-open "$URL" >/dev/null 2>&1 || true
    elif command -v open >/dev/null 2>&1; then
        open "$URL" >/dev/null 2>&1 || true
    fi
}

if our_instance_running; then
    say "SigmaForge is already running at $URL"
    open_browser
    exit 0
fi

if port_in_use; then
    fail "Port $PORT is already in use by another program, so SigmaForge was not started. Close that program, or pick another port:  SIGMAFORGE_PORT=8808 ./start.sh"
fi

# Open the browser once OUR server (the process this script becomes) answers.
(
    for _ in $(seq 1 60); do
        if our_instance_running; then open_browser; exit 0; fi
        sleep 0.5
    done
) &

say "Starting SigmaForge at $URL   (press Ctrl+C to stop)"
mkdir -p "$TOOLS"
echo "$$" > "$PIDFILE"
exec "$VPY" -m uvicorn backend.main:app --host "$HOST" --port "$PORT"
