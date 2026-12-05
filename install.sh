#!/usr/bin/env bash
# SSHield installer: copies sshield.sh to /usr/local/bin/sshield (root), so it
# is available to every user from any directory, or to ~/.local/bin/sshield
# with --user (no root, that account only).
#
# Usage (from a cloned repository):
#   sudo bash install.sh
#   bash install.sh --user
# Or straight from GitHub:
#   curl -fsSL https://raw.githubusercontent.com/antonioferreira2/sshield-hardening/main/install.sh | sudo bash
#
# To uninstall: sudo rm -f /usr/local/bin/sshield
#               rm -f ~/.local/bin/sshield

set -euo pipefail

REPO_RAW="https://raw.githubusercontent.com/antonioferreira2/sshield-hardening/main"
USER_INSTALL=false

usage() {
  cat <<'EOS'
Usage: bash install.sh [--user]

  (no flags)  installs to /usr/local/bin/sshield — needs root
  --user      installs to ~/.local/bin/sshield — no root, your account only
EOS
}

while [ "$#" -gt 0 ]; do
  case "$1" in
    --user|-u) USER_INSTALL=true ;;
    -h|--help) usage; exit 0 ;;
    *) echo "Unknown option: $1" >&2; usage >&2; exit 2 ;;
  esac
  shift
done

if $USER_INSTALL; then
  TARGET="$HOME/.local/bin/sshield"
else
  TARGET="/usr/local/bin/sshield"
  if [ "$(id -u)" -ne 0 ]; then
    echo "Error: run it with root (sudo bash install.sh) or use --user." >&2
    exit 1
  fi
fi

# With 'curl | sudo bash' BASH_SOURCE is empty: nothing is local, so the script
# is always downloaded from GitHub (avoids installing a sshield.sh left in the
# current directory).
SELF="${BASH_SOURCE[0]:-}"
SRC_DIR=""
if [ -n "$SELF" ]; then
  SRC_DIR="$(cd "$(dirname "$SELF")" 2>/dev/null && pwd || echo "")"
fi
TMP=""
if [ -n "$SRC_DIR" ] && [ -f "$SRC_DIR/sshield.sh" ]; then
  SRC="$SRC_DIR/sshield.sh"
else
  command -v curl >/dev/null 2>&1 || { echo "Error: curl not found." >&2; exit 1; }
  TMP="$(mktemp)"
  trap 'rm -f "$TMP"' EXIT
  curl -fsSL "$REPO_RAW/sshield.sh" -o "$TMP"
  SRC="$TMP"
fi

bash -n "$SRC"

if $USER_INSTALL; then
  mkdir -p "$HOME/.local/bin"
fi
install -m 755 "$SRC" "$TARGET"
echo "SSHield installed at $TARGET"

if $USER_INSTALL; then
  case ":${PATH:-}:" in
    *":$HOME/.local/bin:"*) ;;
    *) echo "Note: $HOME/.local/bin is not on the PATH of this session."
       echo "      Open a new session (your ~/.profile handles it) or run:" >&2
       echo "      export PATH=\"\$HOME/.local/bin:\$PATH\"" >&2 ;;
  esac
  echo "Run: sshield --status"
else
  echo "Run: sudo sshield --help"
fi
