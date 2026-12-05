#!/usr/bin/env bash
# =============================================================================
#  Prepares a throwaway Rocky/Alma 9 container for sshield_selftest.sh.
#
#  Usage (from run-selftest-in-container.sh):
#    docker exec -i <name> bash -euo pipefail -s -- rocky9
#
#  This is the RHEL-family counterpart of container-setup.sh: it installs the
#  packages with dnf itself, starts sshd.service (there is no ssh.socket here)
#  and firewalld, which the self-test then drives for real (port opened, rich
#  rule with a limit, rule removed again). SELinux itself cannot be enforced
#  inside Docker on a non-SELinux host, so the script only reports its state.
# =============================================================================
set -euo pipefail

VER="${1:?uso: container-setup-rhel.sh rocky9}"

dnf -y -q install openssh-server firewalld policycoreutils policycoreutils-python-utils \
  iproute procps-ng >/dev/null

mkdir -p /opt/sshield
cp /opt/sshield-src/*.sh /opt/sshield/
chmod 755 /opt/sshield/*.sh

. /etc/os-release
echo "distro: $PRETTY_NAME"

ssh-keygen -A >/dev/null 2>&1
# sem sshd.service a correr o RuntimeDirectory nao existe (necessario ao sshd -t)
mkdir -p /run/sshd && chmod 755 /run/sshd

systemctl enable --now firewalld
systemctl enable --now sshd
sleep 3

# O sshield deteta o utilizador de administracao (primeiro uid >= 1000); a
# imagem pode ja trazer um. Deixa chave para a raiz e para esse utilizador, para
# os passos root/chaves correrem.
ADMIN="$(awk -F: '$3 >= 1000 && $3 < 65534 { print $1; exit }' /etc/passwd)"
if [ -z "$ADMIN" ]; then
  useradd -m -s /bin/bash sshield
  ADMIN=sshield
fi
ssh-keygen -t ed25519 -N '' -f /tmp/k >/dev/null 2>&1
for u in root "$ADMIN"; do
  h="$(getent passwd "$u" | cut -d: -f6)"
  [ -n "$h" ] && [ -d "$h" ] || continue
  mkdir -p "$h/.ssh" && chmod 700 "$h/.ssh"
  cat /tmp/k.pub > "$h/.ssh/authorized_keys" && chmod 600 "$h/.ssh/authorized_keys"
done
printf 'admin: %s (%s)\n' "$ADMIN" "$(getent passwd "$ADMIN" | cut -d: -f6)"

printf 'sshd: %s | sshd.service: %s | firewalld: %s | SELinux: %s\n' \
  "$(command -v sshd)" "$(systemctl is-active sshd 2>&1)" \
  "$(firewall-cmd --state 2>&1)" "$(getenforce 2>/dev/null || echo Absent)"
ss -ltn 2>/dev/null | awk 'NR>1 { print $4 }' | sort -u | tr '\n' ' '
echo
