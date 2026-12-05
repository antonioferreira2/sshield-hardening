#!/usr/bin/env bash
# =============================================================================
#  SSHield — guided test on a real Linux server (with checks and undo)
#
#  What it does, in order:
#    1. pre-flight: root, supported distro, valid sshd  (changes nothing)
#    2. read-only paths: --version, --help, --status, --dry-run, --monitor
#       (one frame) and the argument refusals (--interval, --restore-guard)
#    3. menu Backup             → checks snapshot + drop-in created
#    4. menu Change port 2222   → checks sshd -t, listening on 2222, UFW
#    5. menu Validate           → checks reload and firewall rule
#    6. menu Root / menu Keys   → only with --with-lockdown (turns password
#       auth off; left out by default so you cannot lock yourself out)
#    7. menu Close 22           → only with --with-close22
#    8. menu Undo               → checks byte-for-byte restore
#       (menu positions are read from sshield.sh, not hard-coded here)
#    9. cleanup: removes what the test created and returns to the start state
#
#  Usage:  sudo bash sshield_selftest.sh
#          sudo bash sshield_selftest.sh --with-close22 --with-lockdown
#
#  Before you start: open a SECOND SSH session (or the provider console) and
#  leave it open. This session survives the port change, but that second one
#  is how you recover if something goes wrong.
# =============================================================================
set -uo pipefail

HERE="$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")" && pwd)"
SSHIELD="$HERE/sshield.sh"
SSH_PORT=2222
SSHD_CONFIG=/etc/ssh/sshd_config
DROPIN_DIR=/etc/ssh/sshd_config.d
DROPIN="$DROPIN_DIR/99-hardening.conf"
SOCKET_CONF=/etc/systemd/system/ssh.socket.d/99-sshield.conf
BACKUP_DIR=/var/backups/sshield
TS="$(date '+%Y%m%d-%H%M%S')"
WORK="/root/sshield-selftest-$TS"
LOG="$WORK/transcript.log"

WITH_CLOSE22=false
WITH_LOCKDOWN=false
for arg in "$@"; do
  case "$arg" in
    --with-close22)  WITH_CLOSE22=true ;;
    --with-lockdown) WITH_LOCKDOWN=true ;;
    -h|--help) sed -n '2,25p' "${BASH_SOURCE[0]}"; exit 0 ;;
    *) printf 'opção desconhecida: %s\n' "$arg" >&2; exit 2 ;;
  esac
done

PASS=0; FAIL=0
if [ -t 1 ]; then C_OK=$'\033[32m'; C_NO=$'\033[31m'; C_W=$'\033[33m'; C_0=$'\033[0m'; else C_OK=""; C_NO=""; C_W=""; C_0=""; fi

h1()    { printf '\n\033[1m== %s ==\033[0m\n' "$*" | tee -a "$LOG"; }
ok()    { PASS=$((PASS + 1)); printf '  %s✓%s %s\n' "$C_OK" "$C_0" "$1" | tee -a "$LOG"; }
bad()   { FAIL=$((FAIL + 1)); printf '  %s✗%s %s\n' "$C_NO" "$C_0" "$1" | tee -a "$LOG"; }
warn()  { printf '  %s!%s %s\n' "$C_W" "$C_0" "$1" | tee -a "$LOG"; }
note()  { printf '    %s\n' "$1" | tee -a "$LOG"; }

rescue_hint() {
  {
    printf '\n--- Se o SSH não voltar, corre isto numa consola do fornecedor: ---\n'
    printf 'BK=$(ls -1d %s/2* 2>/dev/null | head -1)\n' "$BACKUP_DIR"
    printf 'cp -a "$BK/sshd_config" %s\n' "$SSHD_CONFIG"
    printf 'rm -f %s %s\n' "$DROPIN" "$SOCKET_CONF"
    printf 'systemctl daemon-reload\n'
    printf 'systemctl reload ssh 2>/dev/null || systemctl restart ssh\n'
    printf 'ss -ltn | grep -E ":22|:2222"\n'
    printf '%s\n' '------------------------------------------------------------------'
  } | tee -a "$LOG"
}

die() { printf '\n%sABORTADO:%s %s\n' "$C_NO" "$C_0" "$*" | tee -a "$LOG"; rescue_hint; exit 1; }

# ---------------------------------------------------------------- utilidades --
eff()          { sshd -T 2>/dev/null | awk -v k="$1" 'tolower($1) == tolower(k) { print $2; exit }'; }
hash_cfg()     { sha256sum "$SSHD_CONFIG" 2>/dev/null | awk '{ print $1 }'; }
dropins()      { ls -1 "$DROPIN_DIR" 2>/dev/null | tr '\n' ' '; }
listening()    { grep -qE "[:.]$1\$" < <(ss -ltn 2>/dev/null | awk '{ print $4 }'); }
banner_ok()    { local p="$1" out; out="$(timeout 6 bash -c "exec 3<>/dev/tcp/127.0.0.1/$p && head -c 4 <&3" 2>/dev/null)"; [ "$out" = "SSH-" ]; }
ufw_active()   { grep -qi 'status: active' <<< "$(ufw status 2>/dev/null | head -1)"; }
ufw_has()      { grep -qE "(^|[^0-9])$1/tcp" <<< "$(ufw status 2>/dev/null)"; }
socket_mode()  { systemctl is-active --quiet ssh.socket 2>/dev/null; }
sshd_ok()      { sshd -t 2>/dev/null; }

# Firewall: UFW no Debian/Ubuntu, firewalld na família RHEL. As mesmas
# verificações servem para os dois, para o teste correr nas duas famílias.
firewalld_on() { command -v firewall-cmd >/dev/null 2>&1 && firewall-cmd --state >/dev/null 2>&1; }
fw_on()        { firewalld_on || ufw_active; }
fw_name()      { if firewalld_on; then printf 'firewalld'; elif ufw_active; then printf 'ufw'; else printf 'nenhum'; fi; }
fw_has() { # porta
  local p="$1"
  if firewalld_on; then
    firewall-cmd --quiet --query-port="$p/tcp" 2>/dev/null && return 0
    firewall-cmd --quiet --permanent --query-port="$p/tcp" 2>/dev/null && return 0
    fw_limited "$p" && return 0
    [ "$p" = "22" ] && firewall-cmd --quiet --query-service=ssh 2>/dev/null && return 0
    return 1
  fi
  ufw_has "$p"
}
fw_limited() { # porta — regra com limite (rich rule no firewalld, limit no UFW)
  if firewalld_on; then
    # O firewalld mostra os atributos entre aspas em --list-rich-rules; a query
    # evita depender dessa formatação.
    firewall-cmd --quiet --permanent --query-rich-rule="rule family=ipv4 port port=$1 protocol=tcp limit value=6/m accept" 2>/dev/null && return 0
    firewall-cmd --permanent --list-rich-rules 2>/dev/null | grep -qE "port port=\"?$1\"?[[:space:]].*limit value=\"?6/m\"?"
  else
    grep -qE "(^|[^0-9])$1/tcp[[:space:]].*LIMIT" <<< "$(ufw status 2>/dev/null)"
  fi
}
# O serviço chama-se ssh no Ubuntu/Debian e sshd na família RHEL.
service_reload() {
  systemctl reload ssh 2>/dev/null || systemctl reload sshd 2>/dev/null \
    || systemctl restart ssh 2>/dev/null || systemctl restart sshd 2>/dev/null || true
}

# Posição de uma opção no menu principal, lida do próprio sshield.sh: a lista
# muda quando entram passos novos, por isso nada de números à mão.
menu_index() { # <chave>  ex.: undo, port, close22
  awk '/^main_menu\(\) \{/,/^\}/' "$SSHIELD" \
    | grep -oE '^[[:space:]]*"[a-z0-9]+\|' \
    | sed 's/[^a-z0-9]//g' \
    | grep -nx -- "$1" \
    | cut -d: -f1
}
menu_or_die() { # <chave>
  local n
  n="$(menu_index "$1")"
  [ -n "$n" ] || die "não encontrei a opção '$1' no menu principal de $SSHIELD"
  printf '%s' "$n"
}

# Conduz uma opção do menu: drive <opção> [respostas dos prompts, por ordem]
# Quando o stdin não é um tty, o pause() dos msgbox devolve logo — só as
# confirmações (sim/não, onde '' vale sim) e os ui_input consomem linhas.
# No menu, texto não numérico é ignorado e 0 sai, logo respostas a mais são inofensivas.
drive() {
  local num="$1"; shift
  { printf '%s\n' "$num"
    [ "$#" -eq 0 ] || printf '%s\n' "$@"
    printf '0\n0\n'
  } | "$SSHIELD" --lang pt 2>&1 | tee -a "$LOG"
  return 0
}

# ---------------------------------------------------------------- pré-voo -----
mkdir -p "$WORK" || exit 1
: > "$LOG"
printf 'SSHield selftest %s\ntranscript: %s\n' "$TS" "$LOG" >> "$LOG"

[ "$(id -u)" -eq 0 ] || die "corre como root:  sudo bash $(basename "${BASH_SOURCE[0]}")"
[ -t 0 ] || die "corre num terminal interactivo (há confirmações para dar)"
[ -f "$SSHIELD" ] || die "não encontro $SSHIELD (o teste tem de estar na mesma pasta do sshield.sh)"

h1 "Pré-voo (nada é alterado)"
# shellcheck disable=SC1091
. /etc/os-release 2>/dev/null || true
note "sistema: ${PRETTY_NAME:-desconhecido} / kernel $(uname -r)"
case "${ID:-} ${ID_LIKE:-}" in
  *ubuntu*|*debian*) SELFTEST_FAMILY=debian ;;
  *rhel*|*fedora*|*centos*|*rocky*|*almalinux*|*oracle*) SELFTEST_FAMILY=rhel ;;
  *) SELFTEST_FAMILY=unknown ;;
esac
if [ "$SELFTEST_FAMILY" = unknown ]; then
  die "distro não suportada (${ID:-?}); o script recusa por desenho"
fi
ok "distro suportada pelo SSHield (família $SELFTEST_FAMILY)"
bash -n "$SSHIELD" && ok "bash -n sem erros de sintaxe" || die "sshield.sh tem erro de sintaxe"
if sshd_ok; then ok "sshd -t passa antes de mexer (base sã)" ; else die "sshd -t já falha antes do teste; corrige isso primeiro"; fi
note "sessão actual: ${SSH_CONNECTION:-?}   (abre uma segunda sessão antes de continuar)"

CFG_HASH_PRE="$(hash_cfg)"
DROPINS_PRE="$(dropins)"
DROPIN_PRE_EXISTED=no
case " $DROPINS_PRE " in *" 99-hardening.conf "*) DROPIN_PRE_EXISTED=yes ;; esac
PORT_PRE="$(eff Port)"; PORT_PRE="${PORT_PRE:-22}"
SOCKET_PRE=no;  [ -f "$SOCKET_CONF" ] && SOCKET_PRE=yes
FW_PRE=no;      fw_on && FW_PRE=yes
FW_NAME="$(fw_name)"
RULE2222_PRE=no; fw_has "$SSH_PORT" && RULE2222_PRE=yes
SELINUX_PRE=Absent
command -v getenforce >/dev/null 2>&1 && SELINUX_PRE="$(getenforce 2>/dev/null || echo Absent)"
M_BACKUP="$(menu_or_die backup)"
M_PORT="$(menu_or_die port)"
M_ROOT="$(menu_or_die root)"
M_KEYS="$(menu_or_die keys)"
M_VALIDATE="$(menu_or_die validate)"
M_CLOSE22="$(menu_or_die close22)"
M_UNDO="$(menu_or_die undo)"
BK_COUNT_PRE="$(ls -1d "$BACKUP_DIR"/2* 2>/dev/null | wc -l)"
LATEST_PRE=absent
[ -f "$BACKUP_DIR/latest" ] && LATEST_PRE="$(cat "$BACKUP_DIR/latest" 2>/dev/null)"

# Fim do pré-voo: estado registado. A partir daqui há alterações reais.
note "porta SSH actual: $PORT_PRE | firewall: $FW_NAME (activo: $FW_PRE) | SELinux: $SELINUX_PRE | ssh.socket: $([ "$(systemctl is-active ssh.socket 2>/dev/null)" = active ] && echo sim || echo nao)"
printf '\n'
printf 'Isto vai alterar sem pedir mais nada: %s, %s, %s e o firewall.\n' \
  "$DROPIN" "$BACKUP_DIR" "$SOCKET_CONF"
printf 'Escreve TESTAR para continuar (qualquer outra coisa aborta): '
read -r ANSWER || die "sem resposta"
[ "$ANSWER" = "TESTAR" ] || { printf 'abortado a pedido.\n'; exit 0; }
h1 "Estado inicial"
{ printf 'cfgfhash=%s\ndropins=%s\nporta=%s\nsocket=%s\nfirewall=%s:%s\nregra2222=%s\nselinux=%s\n' \
    "$CFG_HASH_PRE" "$DROPINS_PRE" "$PORT_PRE" "$SOCKET_PRE" "$FW_NAME" "$FW_PRE" "$RULE2222_PRE" "$SELINUX_PRE"; } >> "$LOG"

# ------------------------------------------- 1. caminhos só de leitura --------
h1 "1. Caminhos só de leitura (--version, --help, --status)"
"$SSHIELD" --version 2>&1 | tee -a "$LOG" | tail -1
grep -qE 'SSHield [0-9]' <<< "$("$SSHIELD" --version 2>&1)" && ok "--version responde" || bad "--version não devolveu versão"
"$SSHIELD" --help >/dev/null 2>&1 && ok "--help sai com 0" || bad "--help falhou"
"$SSHIELD" --status >> "$LOG" 2>&1
"$SSHIELD" --status >/dev/null 2>&1; RC=$?
[ "$RC" -eq 0 ] || warn "--status devolveu $RC (esperado antes do endurecimento: há verificações falhadas)"
[ "$(hash_cfg)" = "$CFG_HASH_PRE" ] && [ "$(dropins)" = "$DROPINS_PRE" ] \
  && ok "--status não alterou a configuração" || bad "--status alterou ficheiros (devia ser só leitura)"
listening "$PORT_PRE" && ok "porta $PORT_PRE continua a escutar" || bad "porta $PORT_PRE desapareceu após --status"

h1 "2. Simulação (--dry-run) não toca no sistema"
"$SSHIELD" --dry-run >/tmp/sshield-dry.$$ 2>&1 <<< '0'
grep -qiE 'simula|dry' /tmp/sshield-dry.$$ && ok "--dry-run correu e anunciou simulação" || bad "--dry-run não anunciou simulação"
rm -f /tmp/sshield-dry.$$
[ "$(hash_cfg)" = "$CFG_HASH_PRE" ] && [ "$(dropins)" = "$DROPINS_PRE" ] \
  && ok "--dry-run não alterou a configuração" || bad "--dry-run alterou ficheiros"

# Ramo RHEL simulado (só deteção; nada é executado).
rhel_out="$("$SSHIELD" --dry-run --verbose --sim-distro almalinux 2>&1 <<< '0')"
[[ "$rhel_out" == *'família=rhel pkgs=dnf firewall=firewalld'* ]] && ok "simulação almalinux: família rhel, dnf e firewalld" || bad "simulação almalinux não detetou família rhel/dnf/firewalld"

h1 "2b. Monitor (--monitor) é só de leitura"
"$SSHIELD" --monitor >/tmp/sshield-mon.$$ 2>&1
[ -s /tmp/sshield-mon.$$ ] && ok "--monitor devolveu um frame" || bad "--monitor não escreveu nada"
grep -qE 'SSHield.*monitor' /tmp/sshield-mon.$$ && ok "cabeçalho do monitor presente" || warn "sem cabeçalho do monitor neste terminal"
grep -q $'\e\[' /tmp/sshield-mon.$$ && warn "saída com escapes ANSI (terminal não interativo devia ser texto simples)" \
  || ok "sem escapes ANSI fora de um tty"
rm -f /tmp/sshield-mon.$$
[ "$(hash_cfg)" = "$CFG_HASH_PRE" ] && [ "$(dropins)" = "$DROPINS_PRE" ] \
  && ok "--monitor não alterou a configuração" || bad "--monitor alterou ficheiros"

# ------------------------------- 2c. menu: limpeza antes da caixa -------------
h1 "2c. Menu: limpeza de ecrã antes da caixa (whiptail falso)"
# O whiptail desenha num ecrã alternativo: se o fundo não for limpo antes de a
# caixa abrir, ao fechar reaparece o prompt com os comandos anteriores e parece
# que o programa saiu a meio. Aqui corre o ui_menu real, com um whiptail falso
# que regista o momento em que abre e devolve a opção 2 — sem terminal nem root.
WT_TMP="$(mktemp -d)"
mkdir -p "$WT_TMP/bin"
cat > "$WT_TMP/bin/whiptail" <<'WT'
#!/bin/sh
# O marcador vai por stdout: dentro do ui_menu, o stdout do whiptail é o stderr
# do script (o idioma 3>&1 1>&2 2>&3). A resposta vai por stderr, que é o canal
# que o ui_menu apanha na substituição $(...).
printf 'CAIXA-ABRIU\n'
printf '%s' "${WT_ANSWER:-2}" >&2
WT
chmod +x "$WT_TMP/bin/whiptail"
{
  sed -n '/^ui_dims()/,/^}/p; /^ui_clean()/,/^}/p; /^ui_menu()/,/^}/p' "$SSHIELD"
  printf 't() { printf "%%s" "$1"; }\n'
  printf 'UI_H=""; UI_0=""\n'
} > "$WT_TMP/lib.sh"
PATH="$WT_TMP/bin:$PATH" WT_ANSWER=2 bash -c '
  . "$1"
  UI=whiptail
  printf "ANS=%s" "$(ui_menu "Titulo" "Texto" "a|A|desc a" "b|B|desc b")"
' _ "$WT_TMP/lib.sh" > "$WT_TMP/out" 2> "$WT_TMP/err"
# O clear não leva newline, por isso compara-se o offset de bytes no mesmo
# stream: a sequência tem de estar antes do marcador de abertura da caixa.
WT_CLEAR_OFF="$(grep -abo $'\033\[H\033\[2J' "$WT_TMP/err" | head -1 | cut -d: -f1)"
WT_OPEN_OFF="$(grep -abo 'CAIXA-ABRIU' "$WT_TMP/err" | head -1 | cut -d: -f1)"
if [ -n "$WT_CLEAR_OFF" ] && [ -n "$WT_OPEN_OFF" ] && [ "$WT_CLEAR_OFF" -lt "$WT_OPEN_OFF" ]; then
  ok "ecrã limpo antes de a caixa abrir (byte $WT_CLEAR_OFF < $WT_OPEN_OFF)"
else
  bad "a limpeza não saiu antes da caixa (clear=${WT_CLEAR_OFF:-ausente} caixa=${WT_OPEN_OFF:-ausente})"
fi
[ "$(cat "$WT_TMP/out")" = "ANS=b" ] && ok "resposta do menu chega certa (opção 2 → b)" \
  || bad "resposta do menu errada: $(cat "$WT_TMP/out")"
# No modo texto nada é limpo: o histórico do terminal tem de continuar visível.
printf '1\n' | bash -c '
  . "$1"
  UI=text
  printf "ANS=%s" "$(ui_menu "Titulo" "Texto" "a|A|desc a" "b|B|desc b")"
' _ "$WT_TMP/lib.sh" > "$WT_TMP/out2" 2> "$WT_TMP/err2"
[ "$(cat "$WT_TMP/out2")" = "ANS=a" ] && ok "modo texto devolve a opção 1 (a)" \
  || bad "modo texto devolveu: $(cat "$WT_TMP/out2")"
if grep -q $'\033' "$WT_TMP/err2"; then
  bad "modo texto emitiu escapes (devia deixar o ecrã como está)"
else
  ok "modo texto não limpa o ecrã (sem escapes)"
fi
rm -rf "$WT_TMP"

# ---------------------------------- 2d. validações de argumentos --------------
h1 "2d. Validações de argumentos (--interval e --restore-guard)"
# Um valor inválido tem de sair com rc 2 e uma mensagem, e não ser aceite para
# falhar mais tarde. Só se olha para a última linha da saída: é a mensagem de
# erro, e não depende do que o pré-voo imprimir antes. Nada disto toca no sshd.
ARG_TMP="$WORK/args"
mkdir -p "$ARG_TMP"
ARG_N=0
ARG_GUARD_MSG=""
ARG_GUARD_SAME=yes
ARG_FILE="$ARG_TMP/nao-e-um-snapshot"
printf 'nao sou um snapshot\n' > "$ARG_FILE"
ARG_DIR="$ARG_TMP/pasta-sem-sshd-config"
mkdir -p "$ARG_DIR"

refuse_arg() { # <grupo> <descrição> <texto esperado na mensagem> <argumentos...>
  local group=$1 desc=$2 want=$3; shift 3
  local f rc last
  ARG_N=$((ARG_N + 1))
  f="$ARG_TMP/$ARG_N"
  "$SSHIELD" --lang pt "$@" > "$f" 2>&1
  rc=$?
  last="$(tail -n1 "$f")"
  if [ "$rc" -eq 2 ] && [[ "$last" == *"$want"* ]]; then
    ok "recusa com rc=2: $desc"
  else
    bad "devia recusar com rc=2 e '$want' — $desc (rc=$rc, última linha: ${last:-vazia})"
  fi
  if [ "$group" = guard ]; then
    if [ -z "$ARG_GUARD_MSG" ]; then ARG_GUARD_MSG="$last"
    elif [ "$ARG_GUARD_MSG" != "$last" ]; then ARG_GUARD_SAME=no; fi
  fi
}

refuse_arg interval "--interval sem valor" "--interval" --interval
refuse_arg interval "--interval não numérico" "--interval" --interval abc
refuse_arg interval "--interval abaixo do mínimo (0)" "--interval" --interval 0
refuse_arg interval "--interval acima do máximo (31)" "--interval" --interval 31

refuse_arg guard "--restore-guard sem valor" "--restore-guard" --restore-guard
refuse_arg guard "--restore-guard seguido de outra opção" "--restore-guard" --restore-guard --monitor
refuse_arg guard "--restore-guard com caminho inexistente" "--restore-guard" --restore-guard "$ARG_TMP/nao-existe"
refuse_arg guard "--restore-guard sobre um ficheiro" "--restore-guard" --restore-guard "$ARG_FILE"
refuse_arg guard "--restore-guard sobre pasta sem sshd_config" "--restore-guard" --restore-guard "$ARG_DIR"

[ "$ARG_GUARD_SAME" = yes ] && ok "as recusas do --restore-guard usam todas a mesma mensagem" \
  || bad "as recusas do --restore-guard não dizem todas o mesmo"
rm -rf "$ARG_TMP"
[ "$(hash_cfg)" = "$CFG_HASH_PRE" ] && [ "$(dropins)" = "$DROPINS_PRE" ] \
  && ok "as recusas de argumentos não alteraram a configuração" || bad "as recusas de argumentos alteraram ficheiros"

# ------------------------------------------------ 3. backup (menu 3) ----------
h1 "3. Backup (menu $M_BACKUP)"
drive "$M_BACKUP" "s" >/dev/null
BK_NOW="$(ls -1d "$BACKUP_DIR"/2* 2>/dev/null | wc -l)"
[ "$BK_NOW" -gt "$BK_COUNT_PRE" ] && ok "novo snapshot criado em $BACKUP_DIR" || bad "não apareceu snapshot novo"
[ -f "$BACKUP_DIR/latest" ] && ok "ficheiro 'latest' presente" || bad "'latest' não foi escrito"
BK_LAST="$BACKUP_DIR/$(cat "$BACKUP_DIR/latest" 2>/dev/null)"
[ -f "$BK_LAST/sshd_config" ] && cmp -s "$BK_LAST/sshd_config" "$SSHD_CONFIG" \
  && ok "snapshot tem cópia fiel do sshd_config" || bad "snapshot sem cópia do sshd_config"
[ -d "$BK_LAST/sshd_config.d" ] && ok "snapshot inclui sshd_config.d/" || bad "snapshot sem sshd_config.d/"

[ -f "$DROPIN" ] && ok "drop-in 99-hardening.conf criado" || bad "drop-in não foi criado"
sshd_ok && ok "sshd -t continua válido" || bad "sshd -t falhou após o backup"
[ "$(eff Port)" = "$PORT_PRE" ] && ok "porta ainda $PORT_PRE (backup não mudou nada de rede)" || bad "a porta mudou no passo de backup"

# ------------------------------------------------ 4. porta 2222 (menu 4) ------
h1 "4. Porta 2222 (menu $M_PORT)"
drive "$M_PORT" "s" "s" >/dev/null
grep -qE "^[[:space:]]*Port[[:space:]]+$SSH_PORT" "$DROPIN" 2>/dev/null \
  && ok "drop-in tem 'Port $SSH_PORT'" || bad "drop-in sem 'Port $SSH_PORT'"
[ "$(eff Port)" = "$SSH_PORT" ] && ok "configuração efectiva: Port $SSH_PORT" || bad "Port efectiva = $(eff Port)"
sshd_ok && ok "sshd -t válido depois da mudança" || bad "sshd -t falhou: o rollback devia ter actuado"
listening "$SSH_PORT" && ok "SSH a escutar em $SSH_PORT" || bad "nada a escutar em $SSH_PORT"
banner_ok "$SSH_PORT" && ok "banner SSH em $SSH_PORT (ligação real aceite)" || bad "sem banner SSH em $SSH_PORT"
# regressão: dois backups no mesmo segundo não podem partilhar pasta
nested="$(find "$BACKUP_DIR" -type d -path '*/sshd_config.d/sshd_config.d' 2>/dev/null)"
[ -z "$nested" ] && ok "nenhum snapshot com sshd_config.d aninhado" \
  || bad "snapshot com sshd_config.d aninhado: $(printf '%s' "$nested" | tr '\n' ' ')"
if [ "$FW_PRE" = yes ]; then
  fw_has "$SSH_PORT" && ok "$FW_NAME tem regra para $SSH_PORT/tcp" || bad "$FW_NAME sem regra para $SSH_PORT/tcp"
else
  note "firewall inactivo neste servidor ($FW_NAME) — regra não testada"
fi
# SELinux: a porta tem de estar etiquetada, senão o sshd não arranca nela em Enforcing.
case "$SELINUX_PRE" in
  Enforcing|Permissive)
    if semanage port -l 2>/dev/null | awk -v p="$SSH_PORT" '
         $1 == "ssh_port_t" { n = split($3, a, ","); for (i = 1; i <= n; i++) if (a[i] == p) f = 1 }
         END { exit !f }'; then
      ok "SELinux: $SSH_PORT/tcp etiquetada como ssh_port_t"
    else
      bad "SELinux: $SSH_PORT/tcp sem etiqueta ssh_port_t"
    fi;;
  *) note "SELinux $SELINUX_PRE: etiquetagem de porta não aplicável neste sistema" ;;
esac
if socket_mode; then
  grep -qE "^ListenStream=$SSH_PORT" "$SOCKET_CONF" 2>/dev/null \
    && ok "override do ssh.socket aponta para $SSH_PORT" || bad "ssh.socket activo mas override ausente/errado"
else
  note "sem ssh.socket (modo serviço) — override não aplicável"
fi
listening "$PORT_PRE" && warn "a porta $PORT_PRE ainda escuta (só fecha no menu 9)" || note "porta $PORT_PRE já não escuta"
if grep -q 'sshield-guard' <<< "$(systemctl list-timers --all 2>/dev/null)"; then
  bad "guarda anti-lockout ainda pendente depois de confirmar o acesso"
else
  ok "guarda anti-lockout cancelada depois de confirmar o acesso"
fi

# ------------------------------------------------ 5. validar (menu 7) ---------
h1 "5. Validar (menu $M_VALIDATE)"
drive "$M_VALIDATE" "s" >/dev/null
sshd_ok && ok "sshd -t válido após validar" || bad "sshd -t falhou após validar"
listening "$SSH_PORT" && ok "SSH continua em $SSH_PORT após o reload" || bad "SSH deixou de escutar em $SSH_PORT"
if [ "$FW_PRE" = yes ]; then
  fw_has "$SSH_PORT" && ok "regra de firewall para $SSH_PORT mantida" || bad "perdeu-se a regra de $SSH_PORT"
  if firewalld_on; then
    fw_limited "$SSH_PORT" && ok "firewalld: rich rule com limite de 6/min presente" \
      || bad "firewalld: falta a rich rule com limite para $SSH_PORT"
  fi
fi

# ------------------------------- 5b. validar com porta divergente -------------
h1 "5b. Validar deteta uma porta divergente (step_validate)"
# O passo validar compara a porta efetiva com a pretendida. Se voltar a
# comparar a porta consigo própria, uma configuração divergente passa
# despercebida. Aqui correm o step_validate e o verify_effective reais; só as
# camadas de baixo (sshd -T, escuta, rollback, interface) são falsas.
SV_TMP="$(mktemp -d)"
SV_LOG="$SV_TMP/log"
: > "$SV_LOG"
sed -n '/^verify_effective()/,/^}/p; /^step_validate()/,/^}/p' "$SSHIELD" > "$SV_TMP/lib.sh"
cat > "$SV_TMP/run.sh" <<'SV'
#!/usr/bin/env bash
# lib.sh define verify_effective e step_validate reais. PORT_EFF é o que o
# 'sshd -T' devolveria; LOG_OUT recebe o que o passo registar.
. "$1"
SSH_PORT=2222; DRY_RUN=false; LOGFILE=/dev/null; BK_DIR=""
PORT_EFF="$2"; LOG_OUT="$3"
t()           { printf '%s' "$1"; }   # devolve a chave; o texto não é o alvo
log()         { printf '%s\n' "$*" >> "$LOG_OUT"; }
ui_msgbox()   { :; }
ui_yesno()    { return 0; }
sshd_test()   { return 0; }
fw_active()   { return 1; }
fw_limit()    { :; }
reload_ssh()  { return 0; }
is_socket_activated() { return 1; }
effective()   { printf '%s' "$PORT_EFF"; }
wait_listen() { return 0; }
rollback_ssh() { return 1; }
step_validate
SV
bash "$SV_TMP/run.sh" "$SV_TMP/lib.sh" 22 "$SV_LOG" >/dev/null 2>&1
SV_RC=$?
if [ "$SV_RC" -ne 0 ] && grep -q "efectivo='22' pretendido='$SSH_PORT'" "$SV_LOG" 2>/dev/null; then
  ok "porta efetiva 22 vs pretendida $SSH_PORT: step_validate recusa (rc=$SV_RC)"
else
  bad "porta efetiva 22 vs pretendida $SSH_PORT: step_validate aceitou (rc=$SV_RC) — compara a porta consigo própria?"
fi
: > "$SV_LOG"
bash "$SV_TMP/run.sh" "$SV_TMP/lib.sh" "$SSH_PORT" "$SV_LOG" >/dev/null 2>&1
SV_RC=$?
if [ "$SV_RC" -eq 0 ] && ! grep -q 'pretendido=' "$SV_LOG" 2>/dev/null; then
  ok "porta efetiva $SSH_PORT: step_validate aceita (rc=0)"
else
  bad "porta efetiva $SSH_PORT: step_validate rejeitou uma configuração correta (rc=$SV_RC)"
fi
rm -rf "$SV_TMP"

# ------------------------------- 5c. fw_has_rule vê a rich rule --------------
# Correm o fw_has_rule real de sshield.sh. Quando o fw_limit converte a porta
# numa rich rule, o firewalld deixa de a listar como porta solta: se a função
# só perguntar pela porta, o --status avisa em falso e o passo da porta volta
# a abrir a porta sem limite.
if firewalld_on; then
  h1 "5c. fw_has_rule reconhece a rich rule do firewalld"
  FW_TMP="$(mktemp -d)"
  {
    printf 'DRY_RUN=false\nFIREWALL=firewalld\n'
    sed -n '/^fw_has_limited_rule()/,/^}/p; /^fw_has_rule()/,/^}/p' "$SSHIELD"
  } > "$FW_TMP/lib.sh"
  if (. "$FW_TMP/lib.sh"; fw_has_rule "$SSH_PORT"); then
    ok "fw_has_rule aceita a rich rule com limite para $SSH_PORT"
  else
    bad "fw_has_rule não vê a rich rule de $SSH_PORT (a porta está aberta mas o script diz que não)"
  fi
  if (. "$FW_TMP/lib.sh"; fw_has_rule 65022); then
    bad "fw_has_rule disse que a porta 65022 tem regra (deve recusar uma porta sem regra)"
  else
    ok "fw_has_rule recusa uma porta sem regra (65022)"
  fi
  rm -rf "$FW_TMP"
fi

# ------------------------------------- 6. root e chaves (menus 5 e 6) ---------
h1 "6. Root e chaves (menus 5 e 6)"
if $WITH_LOCKDOWN; then
  drive "$M_ROOT" "s" >/dev/null
  drive "$M_KEYS" "s" >/dev/null
  sshd_ok && ok "sshd -t válido após os passos de root/chaves" || bad "sshd -t falhou após root/chaves"
  grep -qiE 'recus|sem chave|no key' "$LOG" && note "o script recusou um passo por falta de chave (guarda activa)"
  note "aplicado: PermitRootLogin=$(eff PermitRootLogin) PasswordAuthentication=$(eff PasswordAuthentication)"
  listening "$SSH_PORT" && ok "SSH a escutar em $SSH_PORT" || bad "SSH deixou de escutar"
  note "a sessão aberta mantém-se, mas confirma na 2.ª sessão que ainda entras; o passo 8 repõe isto"
else
  note "ignorado: estes passos desligam a autenticação por password"
  note "para os incluir (só se tiveres chave E uma 2.ª sessão aberta): --with-lockdown"
fi

# ------------------------------------------------ 7. fechar 22 (menu 9) ------
if $WITH_CLOSE22; then
  h1 "7. Fechar porta $PORT_PRE (menu $M_CLOSE22)"
  drive "$M_CLOSE22" "$SSH_PORT" "s" "s" >/dev/null
  listening "$PORT_PRE" && bad "porta $PORT_PRE continua aberta" || ok "porta $PORT_PRE fechada"
  listening "$SSH_PORT" && ok "SSH continua em $SSH_PORT" || bad "fechar $PORT_PRE derrubou também $SSH_PORT"
  if [ "$FW_PRE" = yes ]; then
    fw_has "$PORT_PRE" && warn "$FW_NAME mantém regra para $PORT_PRE (ver secção de limpeza)" || ok "$FW_NAME já não tem regra para $PORT_PRE"
    warn "regras de $PORT_PRE apagadas pelo SSHield não são repostas automaticamente; repõe à mão se precisares"
  fi
else
  h1 "7. Fechar porta $PORT_PRE (menu $M_CLOSE22) — ignorado"
  note "não testado; corre com --with-close22 para o incluir"
fi

# ------------------------------------------------ 8. desfazer (menu 11) ------
h1 "8. Desfazer (menu $M_UNDO) — reposição"
if [ -d "$BK_LAST" ]; then
  note "o desfazer repõe o ÚLTIMO snapshot; aponto o 'latest' ao snapshot original do teste"
  printf '%s\n' "$(basename "$BK_LAST")" > "$BACKUP_DIR/latest"
else
  warn "não há snapshot do passo 3; o desfazer vai usar o último que existir"
fi
drive "$M_UNDO" "s" >/dev/null
[ "$(hash_cfg)" = "$CFG_HASH_PRE" ] && ok "sshd_config idêntico ao original (sha256)" || bad "sshd_config diferente do original"
[ "$(dropins)" = "$DROPINS_PRE" ] && ok "sshd_config.d igual ao original: [${DROPINS_PRE}]" || bad "sshd_config.d ficou [$(dropins)]"
[ "$SOCKET_PRE" = yes ] && { [ -f "$SOCKET_CONF" ] && ok "override do socket reposto" || bad "override do socket perdido"; } \
  || { [ -f "$SOCKET_CONF" ] && bad "override do socket não foi removido" || ok "override do socket removido"; }
[ "$(eff Port)" = "$PORT_PRE" ] && ok "Port efectiva voltou a $PORT_PRE" || bad "Port efectiva ficou $(eff Port)"
sshd_ok && ok "sshd -t válido depois do desfazer" || bad "sshd -t falhou depois do desfazer"
listening "$PORT_PRE" && ok "SSH voltou a escutar em $PORT_PRE" || bad "SSH não voltou a $PORT_PRE"
banner_ok "$PORT_PRE" && ok "banner SSH em $PORT_PRE" || bad "sem banner SSH em $PORT_PRE"

# ------------------------------------------------ 9. limpeza final ----------
h1 "9. Limpeza (o que o teste criou e o desfazer não removeu)"
if [ -f "$DROPIN" ] && [ "$DROPIN_PRE_EXISTED" = no ]; then
  rm -f "$DROPIN"
  systemctl daemon-reload 2>/dev/null || true
  service_reload
  ok "drop-in criado pelo teste removido (não existia antes)"
fi
if [ "$FW_PRE" = yes ] && [ "$RULE2222_PRE" = no ] && fw_has "$SSH_PORT"; then
  if firewalld_on; then
    firewall-cmd --permanent --remove-port="$SSH_PORT/tcp" >/dev/null 2>&1 || true
    firewall-cmd --permanent --remove-rich-rule="rule family=ipv4 port port=$SSH_PORT protocol=tcp limit value=6/m accept" >/dev/null 2>&1 || true
    firewall-cmd --reload >/dev/null 2>&1 || true
  else
    ufw --force delete allow "$SSH_PORT/tcp" >/dev/null 2>&1 || true
    if ufw_has "$SSH_PORT"; then   # o passo "validar" cria uma regra do tipo limit
      ufw --force delete limit "$SSH_PORT/tcp" >/dev/null 2>&1 || true
    fi
  fi
  if fw_has "$SSH_PORT"; then
    warn "não consegui remover a regra $SSH_PORT/tcp; remove à mão ($FW_NAME)"
  else
    ok "regra $SSH_PORT/tcp removida do $FW_NAME (o desfazer não a remove)"
  fi
fi
if [ "$FW_PRE" = no ] && fw_on; then
  warn "o firewall ($(fw_name)) ficou activo e não estava no início; decide tu se o mantém"
fi
if [ "$LATEST_PRE" = absent ]; then
  rm -f "$BACKUP_DIR/latest"
else
  printf '%s\n' "$LATEST_PRE" > "$BACKUP_DIR/latest" 2>/dev/null || true
fi
note "os snapshots criados por este teste ficam em $BACKUP_DIR (podes apagá-los quando quiseres)"
sshd_ok && ok "sshd -t válido no fim" || bad "sshd -t inválido no fim — usa o bloco de recuperação abaixo"
listening "$PORT_PRE" && ok "estado final: SSH em $PORT_PRE" || bad "estado final: SSH não está em $PORT_PRE"

# ------------------------------------ dnf real (família RHEL) ----------------
if [ "$SELFTEST_FAMILY" = rhel ]; then
  h1 "dnf real: pkg_refresh (makecache)"
  DNF_TMP="$(mktemp -d)"
  {
    printf 'DRY_RUN=false\nVERBOSE=0\nLOGFILE=%s/dnf.log\nPKG=dnf\n' "$DNF_TMP"
    sed -n '/^log()/,/^}/p; /^sys()/,/^}/p; /^sys_sh()/,/^}/p; /^pkg_refresh()/,/^}/p' "$SSHIELD"
  } > "$DNF_TMP/lib.sh"
  if ( . "$DNF_TMP/lib.sh"; pkg_refresh ); then
    ok "pkg_refresh correu 'dnf -q makecache' contra os repositórios reais"
  else
    bad "pkg_refresh falhou com dnf"
  fi
  rm -rf "$DNF_TMP"
fi

# ------------------------------------ undo dnf (sem pacotes) -----------------
h1 "Undo dnf: history undo com id"
UNDO_TMP="$(mktemp -d)"
{
  printf 'DRY_RUN=false\nVERBOSE=0\nLOGFILE=/dev/null\n'
  sed -n '/^pkg_meta()/,/^}/p; /^pkg_changed()/,/^}/p; /^pkg_undo_dir()/,/^}/p; /^sys()/,/^}/p; /^log()/,/^}/p' "$SSHIELD"
  printf 'dnf() { echo "$*" >> "%s/calls"; }\n' "$UNDO_TMP"
} > "$UNDO_TMP/lib.sh"
mkdir -p "$UNDO_TMP/ok" "$UNDO_TMP/noid"
printf 'action=upgrade\npkg=dnf\nrecord=42\n' > "$UNDO_TMP/ok/meta"
printf 'action=upgrade\npkg=dnf\nrecord=\n' > "$UNDO_TMP/noid/meta"
if (. "$UNDO_TMP/lib.sh"; pkg_undo_dir "$UNDO_TMP/ok") \
  && grep -qx -- '-y history undo 42' "$UNDO_TMP/calls" 2>/dev/null; then
  ok "dnf: chama 'dnf -y history undo 42'"
else
  bad "dnf: não emitiu 'dnf -y history undo 42'"
fi
rm -f "$UNDO_TMP/calls"
if ! (. "$UNDO_TMP/lib.sh"; pkg_undo_dir "$UNDO_TMP/noid") 2>/dev/null \
  && [ ! -e "$UNDO_TMP/calls" ]; then
  ok "dnf: sem id falha sem tocar em pacotes"
else
  bad "dnf: sem id devia falhar sem chamar dnf"
fi
rm -rf "$UNDO_TMP"

# ------------------------------------------------ resumo --------------------
{
  printf '\n================ RESUMO ================\n'
  printf 'passou: %s   falhou: %s\n' "$PASS" "$FAIL"
  printf 'transcript completo: %s\n' "$LOG"
  printf '\nNão coberto por este teste:\n'
  printf '  - extras (menu 10): fail2ban e actualizações automáticas instalam pacotes\n'
  printf '  - interface whiptail/dialog real (o ui_menu é testado com um whiptail falso)\n'
  printf '  - Ubuntu/Debian diferentes desta distro, e servidores com nftables próprio\n'
  printf '  - a fraqueza conhecida do passo "fechar 22": remove regras UFW com "|| true"\n'
  $WITH_CLOSE22   || printf '  - fechar a porta 22 (menu %s): corre com --with-close22\n' "$M_CLOSE22"
  $WITH_LOCKDOWN  || printf '  - root/chaves (menus %s e %s): corre com --with-lockdown\n' "$M_ROOT" "$M_KEYS"
  printf '  - o menu 2 (aplicar tudo) nao foi corrido: faz o mesmo que os passos 3-7\n'
} | tee -a "$LOG"

[ "$FAIL" -eq 0 ] || rescue_hint
printf '\nEnvia-me o ficheiro %s que eu analiso o resultado.\n' "$LOG"
