#!/usr/bin/env bash
# =============================================================================
#  Prepares a throwaway container for sshield_selftest.sh.
#
#  Usage (from run-selftest-in-container.sh):
#    docker exec -i <name> bash -euo pipefail -s -- 22.04|24.04
#
#  Installs sshd, enables ssh.service (22.04) or ssh.socket (24.04), creates
#  host keys and an authorized_keys for root and for ubuntu, and copies the
#  repository scripts to a writable path with the execute bit set (the git
#  checkout stores them as 644 because they run with `bash sshield.sh`).
# =============================================================================
set -euo pipefail

VER="${1:?uso: container-setup.sh 22.04|24.04}"

export DEBIAN_FRONTEND=noninteractive
apt-get update -qq
apt-get install -y -qq openssh-server iproute2 procps >/dev/null

mkdir -p /opt/sshield
cp /opt/sshield-src/*.sh /opt/sshield/
chmod 755 /opt/sshield/*.sh

. /etc/os-release
echo "distro: $PRETTY_NAME"

ssh-keygen -A >/dev/null 2>&1
# sem ssh.service a correr o RuntimeDirectory nao existe (necessario ao sshd -t)
mkdir -p /run/sshd && chmod 755 /run/sshd

if [ "$VER" = "24.04" ]; then
  systemctl enable --now ssh.socket
else
  systemctl enable --now ssh
fi
sleep 3

# o sshield deteta o utilizador de administracao; deixa chave para root e ubuntu
ssh-keygen -t ed25519 -N '' -f /tmp/k >/dev/null 2>&1
for h in /root /home/ubuntu; do
  [ -d "$h" ] || continue
  mkdir -p "$h/.ssh" && chmod 700 "$h/.ssh"
  cat /tmp/k.pub > "$h/.ssh/authorized_keys" && chmod 600 "$h/.ssh/authorized_keys"
done

printf 'sshd: %s | ssh.socket: %s | ssh.service: %s\n' \
  "$(command -v sshd)" "$(systemctl is-active ssh.socket 2>&1)" "$(systemctl is-active ssh 2>&1)"
ss -ltn 2>/dev/null | awk 'NR>1 { print $4 }' | sort -u | tr '\n' ' '
echo
