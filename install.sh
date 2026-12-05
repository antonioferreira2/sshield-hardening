#!/usr/bin/env bash
# SSHield installer: copies sshield.sh to /usr/local/bin/sshield (root), so it
# is available to every user from any directory, or to ~/.local/bin/sshield
# with --user (no root, that account only).
#
# It installs one fixed release — VERSION below — and not whatever happens to be
# on main: sshield.sh is fetched from the tag v$VERSION and its SHA-256 must
# match SHA256, otherwise nothing is installed. With a clone, the file has to be
# that same release; the checksum is enforced there too, so a checkout of main
# does not silently install unreleased code.
#
# The repository is private, so there is no unauthenticated 'curl | sudo bash':
# raw.githubusercontent.com answers 404 without credentials. Install from a
# clone — this script then uses the sshield.sh beside it and needs no network:
#
#   sudo bash install.sh
#   bash install.sh --user
#
# On a machine without a clone, copy both files (scp install.sh sshield.sh ...)
# or let this script download sshield.sh with an authenticated gh session or a
# token that can read the repository:
#
#   GH_TOKEN=... bash install.sh --user
#
# To uninstall: sudo rm -f /usr/local/bin/sshield
#               rm -f ~/.local/bin/sshield

set -euo pipefail

REPO="antonioferreira2/sshield-hardening"
VERSION="1.2.3"
REF="v$VERSION"
# sha256 of sshield.sh at tag $REF — update it together with VERSION.
SHA256="3296bba1349bac796001d7657eec04d85463011d5f77ec495e7a7243811bcbbd"
REPO_RAW="https://raw.githubusercontent.com/$REPO/$REF"
API="https://api.github.com/repos/$REPO/contents"
USER_INSTALL=false

usage() {
  cat <<EOS
Usage: bash install.sh [--user]

  (no flags)  installs to /usr/local/bin/sshield — needs root
  --user      installs to ~/.local/bin/sshield — no root, your account only

Installs SSHield $VERSION (tag $REF). sshield.sh must have sha256
$SHA256, whether it comes from the cloned repository or from the download; if
it does not, nothing is installed.

Run it from the cloned repository; sshield.sh is taken from the same directory.
On another tag, check it out first: git checkout $REF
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

# sha256 of a file, with whichever tool the system has. Prints the hex digest.
sha256_of() { # file
  if command -v sha256sum >/dev/null 2>&1; then
    sha256sum "$1" | awk '{print $1}'
  elif command -v shasum >/dev/null 2>&1; then
    shasum -a 256 "$1" | awk '{print $1}'
  elif command -v openssl >/dev/null 2>&1; then
    openssl dgst -sha256 "$1" | awk '{print $NF}'
  else
    return 1
  fi
}

# Refuses to go on unless $1 is the released sshield.sh.
verify_sshield() { # file
  local file=$1 actual
  if ! actual="$(sha256_of "$file")" || [ -z "$actual" ]; then
    cat >&2 <<EOS
Error: no SHA-256 tool found (sha256sum, shasum or openssl), so sshield.sh
cannot be verified. Install one of them and try again (coreutils, perl or
openssl), or copy sshield.sh from a machine where you already checked it:
  sha256sum sshield.sh   # must print $SHA256
EOS
    exit 1
  fi
  if [ "$actual" != "$SHA256" ]; then
    cat >&2 <<EOS
Error: sshield.sh does not match SSHield $VERSION, so nothing was installed.

  expected (tag $REF): $SHA256
  got:                 $actual

Do not install it. If this is a clone, you are probably not on $REF:
  git checkout $REF
If the file was downloaded, the download was corrupted or tampered with.
EOS
    exit 1
  fi
}

# Downloads sshield.sh at $REF into $1. The repository is private: try the
# public raw URL anyway (it works if the repository is ever opened up), then an
# authenticated gh session, then a token with Contents: read.
fetch_sshield() { # dest
  local dest=$1 tok
  if curl -fsSL "$REPO_RAW/sshield.sh" -o "$dest" 2>/dev/null && [ -s "$dest" ]; then
    return 0
  fi
  if command -v gh >/dev/null 2>&1; then
    if gh api -H "Accept: application/vnd.github.raw" \
        "repos/$REPO/contents/sshield.sh?ref=$REF" > "$dest" 2>/dev/null && [ -s "$dest" ]; then
      return 0
    fi
  fi
  tok="${GH_TOKEN:-${GITHUB_TOKEN:-}}"
  if [ -n "$tok" ]; then
    if curl -fsSL -H "Authorization: Bearer $tok" -H "Accept: application/vnd.github.raw" \
        "$API/sshield.sh?ref=$REF" -o "$dest" 2>/dev/null && [ -s "$dest" ]; then
      return 0
    fi
  fi
  return 1
}

# With 'curl | sudo bash' BASH_SOURCE is empty: nothing is local, so the script
# downloads sshield.sh instead of installing a sshield.sh left in the current
# directory.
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
  if ! fetch_sshield "$TMP"; then
    cat >&2 <<EOS
Error: sshield.sh is not next to this installer and could not be downloaded.

The repository ($REPO) is private, so raw.githubusercontent.com
answers 404 without credentials. Any of these works:

  1. Clone it and run this installer from the repository:
       git clone git@github.com:$REPO.git
       cd sshield-hardening && git checkout $REF && sudo bash install.sh
     Without an SSH key: gh auth login && gh repo clone $REPO

  2. Run the installer with an authenticated gh session or a token:
       GH_TOKEN=... bash install.sh --user
     (system-wide, sudo must preserve the variable: GH_TOKEN=... sudo -E bash install.sh)

  3. Download sshield.sh yourself and put it next to this installer:
       gh api -H 'Accept: application/vnd.github.raw' \\
         repos/$REPO/contents/sshield.sh?ref=$REF > sshield.sh
     Then check it: sha256sum sshield.sh   # $SHA256

  4. Copy both files from another machine:
       scp install.sh sshield.sh you@server:/tmp/
EOS
    exit 1
  fi
  SRC="$TMP"
fi

verify_sshield "$SRC"
bash -n "$SRC"

if $USER_INSTALL; then
  mkdir -p "$HOME/.local/bin"
fi
install -m 755 "$SRC" "$TARGET"
echo "SSHield $VERSION installed at $TARGET (sha256 verified)"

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
