#!/usr/bin/env bash
# =============================================================================
#  Runs sshield_selftest.sh inside a throwaway systemd container.
#
#  Usage:  bash .github/scripts/run-selftest-in-container.sh 22.04|24.04|rocky9
#
#  22.04  → ssh.service enabled (classic service, as on a stock server)
#  24.04  → ssh.socket enabled (socket activation: `Port` is ignored by the unit)
#  rocky9 → RHEL family: dnf, firewalld and SELinux tooling for real
#
#  Everything happens inside the container: the host SSH is never touched and
#  the repository is mounted read-only at /opt/sshield-src.
#  Exit code is non-zero when the self-test reports failures or no summary.
# =============================================================================
set -uo pipefail

VER="${1:?uso: $0 22.04|24.04|rocky9}"
case "$VER" in
  22.04|24.04) FAMILY="ubuntu" ;;
  rocky9)      FAMILY="rhel" ;;
  *) echo "versão não suportada: $VER" >&2; exit 2 ;;
esac

HERE="$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")" && pwd)"
REPO="${GITHUB_WORKSPACE:-$(cd -- "$HERE/../.." && pwd)}"
NAME="sshield-ci-${VER//./}"
OUT="$REPO/ci-logs/$VER"
mkdir -p "$OUT"

cleanup() { docker rm -f "$NAME" >/dev/null 2>&1 || true; }
trap cleanup EXIT

# --- imagem com systemd ------------------------------------------------------
IMG=""
if [ "$FAMILY" = rhel ]; then
  CANDIDATES=("geerlingguy/docker-rockylinux9-ansible:latest" "rockylinux:9")
else
  CANDIDATES=("jrei/systemd-ubuntu:$VER" "geerlingguy/docker-ubuntu${VER//./}-ansible:latest")
fi
for cand in "${CANDIDATES[@]}"; do
  echo "a puxar $cand"
  if docker pull -q "$cand" >/dev/null 2>&1; then IMG="$cand"; break; fi
done
if [ -z "$IMG" ]; then
  echo "ERRO: nenhuma imagem systemd para $VER" >&2
  exit 1
fi
echo "imagem: $IMG"

# As imagens oficiais (rockylinux:9) não arrancam com o systemd por omissão.
RUN_CMD=()
case "$IMG" in
  *geerlingguy*) ;;
  *) [ "$FAMILY" = rhel ] && RUN_CMD=(/usr/sbin/init) ;;
esac

docker run -d --name "$NAME" --privileged --cgroupns=host \
  -v /sys/fs/cgroup:/sys/fs/cgroup:rw \
  -v "$REPO:/opt/sshield-src:ro" \
  "$IMG" ${RUN_CMD[@]+"${RUN_CMD[@]}"} >/dev/null || { echo "ERRO: docker run falhou" >&2; exit 1; }

# --- esperar pelo systemd ----------------------------------------------------
state=""
for _ in $(seq 1 90); do
  state="$(docker exec "$NAME" systemctl is-system-running 2>/dev/null || true)"
  case "$state" in running|degraded) break ;; esac
  sleep 1
done
if [ "$state" != running ] && [ "$state" != degraded ]; then
  echo "ERRO: systemd não arrancou (estado: ${state:-sem resposta})" >&2
  docker logs "$NAME" 2>&1 | tail -50 >&2
  exit 1
fi
echo "systemd: $state"

# --- preparar o sshd dentro do contentor -------------------------------------
SETUP="container-setup.sh"
[ "$FAMILY" = rhel ] && SETUP="container-setup-rhel.sh"
if ! docker exec -i "$NAME" bash -euo pipefail -s -- "$VER" < "$HERE/$SETUP"; then
  echo "ERRO: preparação do contentor falhou" >&2
  exit 1
fi

if [ "$FAMILY" = rhel ]; then
  svc="$(docker exec "$NAME" systemctl is-active sshd 2>/dev/null || true)"
  if [ "$svc" != active ]; then
    echo "ERRO: sshd.service não está ativo (estado: ${svc:-sem resposta})" >&2
    exit 1
  fi
  fw="$(docker exec "$NAME" firewall-cmd --state 2>/dev/null || true)"
  if [ "$fw" != running ]; then
    echo "ERRO: firewalld não está a correr (estado: ${fw:-sem resposta})" >&2
    docker exec "$NAME" systemctl status firewalld --no-pager 2>&1 | tail -30 >&2 || true
    exit 1
  fi
  echo "modo: sshd.service ativo, firewalld $fw, SELinux $(docker exec "$NAME" getenforce 2>/dev/null || echo ausente)"
elif [ "$VER" = "24.04" ]; then
  sock="$(docker exec "$NAME" systemctl is-active ssh.socket 2>/dev/null || true)"
  if [ "$sock" != active ]; then
    echo "ERRO: ssh.socket não está ativo (modo socket é o objectivo deste job)" >&2
    exit 1
  fi
  echo "modo: ssh.socket ativo"
else
  svc="$(docker exec "$NAME" systemctl is-active ssh 2>/dev/null || true)"
  if [ "$svc" != active ]; then
    echo "ERRO: ssh.service não está ativo" >&2
    exit 1
  fi
  echo "modo: ssh.service ativo"
fi

# --- correr o self-test ------------------------------------------------------
echo "a correr o self-test dentro do contentor…"
docker exec -i "$NAME" bash -c \
  "export TERM=xterm; printf 'TESTAR\n' | script -qfc 'bash /opt/sshield/sshield_selftest.sh --with-lockdown' /dev/null" \
  > "$OUT/selftest.log" 2>&1
rc=$?
tr -d '\r' < "$OUT/selftest.log" > "$OUT/selftest.txt"

tpath="$(docker exec "$NAME" bash -c 'ls -t /root/sshield-selftest-*/transcript.log 2>/dev/null | head -1' || true)"
if [ -n "$tpath" ]; then
  docker cp "$NAME:$tpath" "$OUT/transcript.log" >/dev/null 2>&1 || true
fi

# --- resultado ---------------------------------------------------------------
line="$(grep -a 'passou:.*falhou:' "$OUT/selftest.txt" | tail -1 || true)"
if [ -z "$line" ]; then
  echo "ERRO: o self-test não chegou ao resumo (exit $rc)" >&2
  tail -40 "$OUT/selftest.txt" >&2
  exit 1
fi
pass="$(sed -E 's/.*passou: ([0-9]+).*/\1/' <<<"$line")"
fail="$(sed -E 's/.*falhou: ([0-9]+).*/\1/' <<<"$line")"

echo
echo "===== $VER: $line ====="
grep -a '✗' "$OUT/selftest.txt" || true

if [ -n "${GITHUB_STEP_SUMMARY:-}" ]; then
  {
    echo "### Ubuntu $VER — \`$line\`"
    echo
    if [ "$fail" -gt 0 ]; then
      echo '```'
      grep -a '✗' "$OUT/selftest.txt" || true
      echo '```'
    fi
    echo "Log: \`ci-logs/$VER/selftest.log\`"
  } >> "$GITHUB_STEP_SUMMARY"
fi

if [ "$fail" -ne 0 ] || [ "$pass" -lt 30 ]; then
  echo "FALHOU: $pass passaram, $fail falharam" >&2
  exit 1
fi
echo "OK: $pass verificações passaram"
