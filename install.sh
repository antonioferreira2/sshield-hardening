#!/usr/bin/env bash
# Instalador do SSHield: copia sshield.sh para /usr/local/bin/sshield (root),
# disponível em qualquer diretório para todos os utilizadores, ou para
# ~/.local/bin/sshield com --user (sem root, só para essa conta).
#
# Uso (a partir do repositório clonado):
#   sudo bash install.sh
#   bash install.sh --user
# Ou diretamente do GitHub:
#   curl -fsSL https://raw.githubusercontent.com/antonioferreira2/sshield-hardening/main/install.sh | sudo bash
#
# Para desinstalar: sudo rm -f /usr/local/bin/sshield
#                   rm -f ~/.local/bin/sshield

set -euo pipefail

REPO_RAW="https://raw.githubusercontent.com/antonioferreira2/sshield-hardening/main"
USER_INSTALL=false

usage() {
  cat <<'EOS'
Uso: bash install.sh [--user]

  (sem opções)  instala em /usr/local/bin/sshield — precisa de root
  --user        instala em ~/.local/bin/sshield — sem root, para a tua conta
EOS
}

while [ "$#" -gt 0 ]; do
  case "$1" in
    --user|-u) USER_INSTALL=true ;;
    -h|--help) usage; exit 0 ;;
    *) echo "Opção desconhecida: $1" >&2; usage >&2; exit 2 ;;
  esac
  shift
done

if $USER_INSTALL; then
  TARGET="$HOME/.local/bin/sshield"
else
  TARGET="/usr/local/bin/sshield"
  if [ "$(id -u)" -ne 0 ]; then
    echo "Erro: execute com sudo (sudo bash install.sh) ou usa --user." >&2
    exit 1
  fi
fi

# Com 'curl | sudo bash' o BASH_SOURCE vem vazio: nesse caso nada é local e o
# script é sempre descarregado do GitHub (evita instalar um sshield.sh alheio
# que esteja no diretório atual).
SELF="${BASH_SOURCE[0]:-}"
SRC_DIR=""
if [ -n "$SELF" ]; then
  SRC_DIR="$(cd "$(dirname "$SELF")" 2>/dev/null && pwd || echo "")"
fi
TMP=""
if [ -n "$SRC_DIR" ] && [ -f "$SRC_DIR/sshield.sh" ]; then
  SRC="$SRC_DIR/sshield.sh"
else
  command -v curl >/dev/null 2>&1 || { echo "Erro: curl não encontrado." >&2; exit 1; }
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
echo "SSHield instalado em $TARGET"

if $USER_INSTALL; then
  case ":${PATH:-}:" in
    *":$HOME/.local/bin:"*) ;;
    *) echo "Nota: $HOME/.local/bin não está no PATH desta sessão."
       echo "      Abre uma sessão nova (o ~/.profile trata disso) ou corre:" >&2
       echo "      export PATH=\"\$HOME/.local/bin:\$PATH\"" >&2 ;;
  esac
  echo "Execute: sshield --status"
else
  echo "Execute: sudo sshield --help"
fi
