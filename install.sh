#!/usr/bin/env bash
# Instalador do SSHield: copia sshield.sh para /usr/local/bin/sshield,
# disponível em qualquer diretório para todos os utilizadores.
#
# Uso (a partir do repositório clonado):
#   sudo bash install.sh
# Ou diretamente do GitHub:
#   curl -fsSL https://raw.githubusercontent.com/antonioferreira2/sshield-hardening/main/install.sh | sudo bash
#
# Para desinstalar: sudo rm -f /usr/local/bin/sshield

set -euo pipefail

REPO_RAW="https://raw.githubusercontent.com/antonioferreira2/sshield-hardening/main"
TARGET="/usr/local/bin/sshield"

if [ "$(id -u)" -ne 0 ]; then
  echo "Erro: execute com sudo (sudo bash install.sh)." >&2
  exit 1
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
install -m 755 "$SRC" "$TARGET"
echo "SSHield instalado em $TARGET"
echo "Execute: sudo sshield --help"
