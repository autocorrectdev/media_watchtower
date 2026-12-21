#!/usr/bin/env bash
# ==============================================================================
# MEDIA WATCHTOWER - INSTALLER / UPDATER
# ==============================================================================
# Installs Media Watchtower into ~/media_watchtower and starts it.
# Safe to re-run: an existing install is updated in place and its
# config.json (accounts, services, settings) is preserved.
#
# Usage:
#   ./install.sh [branch]
# Branch defaults to the repository's default branch. Pass "alpha" to run
# the newest alpha build.
set -euo pipefail

REPO_URL="https://github.com/autocorrectdev/media_watchtower.git"
BRANCH="${1:-}"
TARGET_DIR="$HOME/media_watchtower"

echo "[*] Media Watchtower installer"
echo "[*] Target directory: $TARGET_DIR"

# --- prerequisites -----------------------------------------------------------
if ! command -v python3 >/dev/null 2>&1; then
    echo "[!] Python 3 is missing. Install it first:  sudo apt install python3 python3-venv python3-pip -y"
    exit 1
fi
if ! command -v git >/dev/null 2>&1; then
    echo "[!] git is missing. Install it first:  sudo apt install git -y"
    exit 1
fi
if ! python3 -c "import venv" >/dev/null 2>&1; then
    echo "[!] The python3 venv module is missing. Install it first:  sudo apt install python3-venv -y"
    exit 1
fi

# --- fetch or update the code ------------------------------------------------
if [ -d "$TARGET_DIR/.git" ]; then
    echo "[*] Existing install found. Updating in place (config.json is kept)..."
    cd "$TARGET_DIR"
    # Older clones still point at the pre-rename repository URL. GitHub
    # redirects it today, but never trust a redirect with your updates.
    git remote set-url origin "$REPO_URL"
    git fetch origin
    if [ -z "$BRANCH" ]; then
        BRANCH="$(git rev-parse --abbrev-ref origin/HEAD | sed 's#^origin/##')"
    fi
    # This directory is an install, not a development checkout: tracked
    # files always reset to the published branch, so a locally edited
    # file (an old run.py, say) can never block the update. Untracked
    # files - config.json, .venv, logs - are left exactly as they are.
    git reset --hard HEAD
    git checkout "$BRANCH" 2>/dev/null || git checkout -B "$BRANCH" "origin/$BRANCH"
    git reset --hard "origin/$BRANCH"
else
    echo "[*] Downloading Media Watchtower..."
    if [ -n "$BRANCH" ]; then
        git clone --branch "$BRANCH" "$REPO_URL" "$TARGET_DIR"
    else
        git clone "$REPO_URL" "$TARGET_DIR"
    fi
    cd "$TARGET_DIR"
fi

# --- python environment ------------------------------------------------------
# A private virtual environment inside the install folder: no sudo, no
# --break-system-packages, nothing sprayed into the system Python.
if [ ! -x ".venv/bin/python" ]; then
    echo "[*] Creating the Python environment..."
    python3 -m venv .venv
fi
echo "[*] Installing dependencies..."
.venv/bin/pip install --quiet --upgrade pip
.venv/bin/pip install --quiet -r requirements.txt

chmod +x run.py media-watchtower 2>/dev/null || true

# --- launch ------------------------------------------------------------------
echo "[*] Starting Media Watchtower..."
.venv/bin/python run.py

echo ""
echo "[+] Done. Open the web interface URL printed above."
echo "[+] Stop it later with:  cd \"$TARGET_DIR\" && .venv/bin/python run.py --stop"
