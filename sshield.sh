#!/usr/bin/env bash
# =============================================================================
#  SSHield  —  Assistente de endurecimento de SSH para Ubuntu / Debian
#  SSH hardening assistant for Ubuntu / Debian
#
#  Autor / Author  : António Lourenço Ferreira
#  Versão / Version: 1.0.0
#  Licença / License: MIT
#
#  Uso rápido / Quick start:
#     sudo ./sshield.sh              # menu interativo / interactive menu
#     sudo ./sshield.sh --status     # relatório só de leitura (cron/CI)
#     ./sshield.sh --dry-run         # simulação, não altera o sistema
#
#  O que faz: backup, porta 2222, sem root, só chave, validação com sshd -t,
#  UFW com rate-limit, deteção de ssh.socket (Ubuntu 22.10+) e de
#  sshd_config.d/50-cloud-init.conf, extras (fail2ban, updates) e desfazer.
# =============================================================================
set -uo pipefail

VERSION="1.1.0"
AUTHOR="António Lourenço Ferreira"
PROG="SSHield"

SSHD_CONFIG="/etc/ssh/sshd_config"
DROPIN_DIR="/etc/ssh/sshd_config.d"
DROPIN="$DROPIN_DIR/99-hardening.conf"
BACKUP_DIR="/var/backups/sshield"
SOCKET_DIR="/etc/systemd/system/ssh.socket.d"
SOCKET_CONF="$SOCKET_DIR/99-sshield.conf"
LOGFILE="/var/log/sshield.log"
SSH_PORT="2222"

DRY_RUN=false
STATUS_ONLY=false
MONITOR_ONLY=false
UI_LANG="pt"
UI="text"
VERBOSE="${VERBOSE:-0}"
SIM_ROOT=""
BK_DIR=""
ADMIN_USER=""

declare -A MSG_PT=() MSG_EN=()
_msg() { MSG_PT["$1"]="$2"; MSG_EN["$1"]="$3"; }

t() {
  local key="$1"; shift
  local str
  if [ "$UI_LANG" = "en" ]; then str="${MSG_EN[$key]:-$key}"; else str="${MSG_PT[$key]:-$key}"; fi
  # O formato vem dos textos internos (nunca do utilizador): é intencional.
  # shellcheck disable=SC2059
  if [ "$#" -gt 0 ]; then printf "$str" "$@"; else printf '%b' "$str"; fi
}

# -----------------------------------------------------------------------------
# Textos / Texts
# -----------------------------------------------------------------------------
_msg menu_title "SSHield — Assistente SSH" "SSHield — SSH assistant"
_msg menu_text "Utilizador: %s   |   Ficheiro: %s\nEscolhe uma opção. Nada é alterado sem confirmação." \
  "User: %s   |   Config: %s\nPick an option. Nothing changes without confirmation."

_msg m_status "Verificar estado (só lê)" "Check status (read-only)"
_msg m_status_d "Relatório ✅/❌/⚠️ de todos os controlos" "✅/❌/⚠️ report of every control"
_msg m_all "Aplicar tudo (guiado)" "Apply everything (guided)"
_msg m_all_d "Executa os passos por ordem, a confirmar cada um" "Runs the steps in order, confirming each one"
_msg m_backup "Backup + 99-hardening.conf" "Backup + 99-hardening.conf"
_msg m_backup_d "Guarda o sshd_config e cria o ficheiro de endurecimento" "Saves sshd_config and creates the hardening file"
_msg m_port "Mudar a porta para 2222" "Change the port to 2222"
_msg m_port_d "Porta nova, com tratamento do ssh.socket" "New port, handling ssh.socket"
_msg m_root "Desativar login de root" "Disable root login"
_msg m_root_d "PermitRootLogin no" "PermitRootLogin no"
_msg m_keys "Autenticação só por chave" "Key-only authentication"
_msg m_keys_d "PasswordAuthentication no + KbdInteractive no" "PasswordAuthentication no + KbdInteractive no"
_msg m_validate "Validar (sshd -t) + UFW 2222" "Validate (sshd -t) + UFW 2222"
_msg m_validate_d "Sintaxe válida e rate-limit da porta nova" "Valid syntax and rate-limit on the new port"
_msg m_verify "Verificar configuração ativa" "Check the active configuration"
_msg m_verify_d "sshd -T e portas em escuta" "sshd -T and listening ports"
_msg m_close22 "Fechar a porta 22" "Close port 22"
_msg m_close22_d "Só depois de entrares pela 2222 numa 2.ª sessão" "Only after logging in on 2222 from a second session"
_msg m_extras "Extras recomendados" "Recommended extras"
_msg m_extras_d "Firewall, fail2ban, atualizações, afinação" "Firewall, fail2ban, updates, tuning"
_msg m_undo "Desfazer (repor backup)" "Undo (restore backup)"
_msg m_undo_d "Volta à configuração original" "Back to the original configuration"
_msg m_lang "Idioma: português / English" "Language: English / português"
_msg m_exit "Sair" "Exit"
_msg m_exit_d "Fechar o SSHield" "Close SSHield"

_msg b_ok "OK" "OK"
_msg b_continue "Continuar" "Continue"

_msg dry_title "Modo de simulação (--dry-run)" "Simulation mode (--dry-run)"
_msg dry_text "Nada será alterado no sistema.\n\nOs ficheiros são escritos numa cópia temporária:\n%s\n\nO log da simulação fica em:\n%s" \
  "Nothing on this system will be changed.\n\nFiles are written to a temporary copy:\n%s\n\nSimulation log:\n%s"
_msg need_root_t "Precisas de sudo" "sudo is required"
_msg need_root_text "Este script altera a configuração do SSH e as regras da firewall.\nCorre assim:\n\n    sudo ./sshield.sh" \
  "This script changes SSH configuration and firewall rules.\nRun it like this:\n\n    sudo ./sshield.sh"
_msg unsupported_t "Distribuição não suportada" "Unsupported distribution"
_msg unsupported_text "Detetei: %s\n\nO SSHield só altera Ubuntu 22.04/24.04 e Debian 12 (e derivados diretos).\nNesta distribuição podes usar apenas:\n\n    ./sshield.sh --status    (relatório, não altera nada)" \
  "Detected: %s\n\nSSHield only changes Ubuntu 22.04/24.04 and Debian 12 (and close derivatives).\nOn this distribution you can only use:\n\n    ./sshield.sh --status    (report, changes nothing)"
_msg no_sshd_t "OpenSSH não encontrado" "OpenSSH not found"
_msg no_sshd_text "O servidor SSH (sshd) não está instalado.\nInstala com:  sudo apt install openssh-server" \
  "The SSH server (sshd) is not installed.\nInstall it with:  sudo apt install openssh-server"

_msg s_backup_title "Passo 1 — Backup e ficheiro de endurecimento" "Step 1 — Backup and hardening file"
_msg s_backup_what "Vou guardar uma cópia de:\n\n  %s\n  %s\n\nDepois crio (ou atualizo) o ficheiro:\n\n  %s\n\nEste ficheiro é incluído automaticamente pelo OpenSSH e é o único que o SSHield altera. O original nunca é apagado." \
  "I will save a copy of:\n\n  %s\n  %s\n\nThen create (or update):\n\n  %s\n\nOpenSSH includes this file automatically and it is the only file SSHield edits. The original is never deleted."
_msg s_backup_done "Backup criado em:\n%s\n\nFicheiro de endurecimento:\n%s" \
  "Backup created in:\n%s\n\nHardening file:\n%s"
_msg s_backup_err "Não consegui criar o backup. Nada foi alterado." "Could not create the backup. Nothing was changed."

_msg s_port_title "Passo 2 — Mudar a porta para 2222" "Step 2 — Change the port to 2222"
_msg s_port_what "A porta 22 é a mais atacada da internet. Vou passar o SSH para a 2222.\n\nAntes de reiniciar, abro a 2222 na firewall (se o UFW estiver ativo), para não cortar a ligação.\n\nIMPORTANTE: no Ubuntu 22.10+ o SSH pode estar em modo 'socket'. Nesse caso a linha Port é ignorada — o SSHield deteta isso e cria o override correto." \
  "Port 22 is the most attacked port on the internet. I will move SSH to 2222.\n\nBefore restarting I open 2222 in the firewall (if UFW is active), so you are not locked out.\n\nIMPORTANT: on Ubuntu 22.10+ SSH may run in 'socket' mode. The Port line is then ignored — SSHield detects this and writes the correct override."
_msg s_port_done "Porta configurada: %s\nModo socket: %s\n\nAbre JÁ uma segunda sessão de teste:\n\n    ssh -p %s %s@<o-teu-servidor>\n\nNão feches esta sessão até confirmares que a nova funciona." \
  "Port set: %s\nSocket mode: %s\n\nOpen a second test session NOW:\n\n    ssh -p %s %s@<your-server>\n\nDo not close this session until the new one works."
_msg s_port_socket_yes "sim (ssh.socket)" "yes (ssh.socket)"
_msg s_port_socket_no "não (sshd normal)" "no (regular sshd)"
_msg s_port_err "Não consegui alterar a porta. Vê o log: %s" "Could not change the port. See the log: %s"
_msg s_write_err "Não consegui escrever a configuração. Vê o log: %s" \
  "Could not write the configuration. See the log: %s"

_msg s_root_title "Passo 3 — Desativar o login de root" "Step 3 — Disable root login"
_msg s_root_what "O root é o utilizador que todos os ataques tentam primeiro.\n\nVou definir:  PermitRootLogin no\n\nPara continuares a administrar, precisas de outro utilizador com sudo e com chave SSH. Vou verificar a chave de '%s' antes de aplicar." \
  "root is the account every attack tries first.\n\nI will set:  PermitRootLogin no\n\nTo keep administering the server you need another user with sudo and an SSH key. I will check the key for '%s' before applying."
_msg no_key_t "Sem chave SSH — operação cancelada" "No SSH key — cancelled"
_msg no_key_text "O utilizador '%s' não tem nenhuma chave pública em:\n\n  %s\n\nSem chave, desativar a password ou o root deixa-te fora do servidor. Nada foi alterado.\n\nComo resolver (no teu computador):\n\n  ssh-keygen -t ed25519\n  ssh-copy-id %s@<o-teu-servidor>\n\nDepois volta a correr o SSHield." \
  "User '%s' has no public key in:\n\n  %s\n\nWithout a key, disabling passwords or root locks you out. Nothing was changed.\n\nHow to fix it (on your computer):\n\n  ssh-keygen -t ed25519\n  ssh-copy-id %s@<your-server>\n\nThen run SSHield again."
_msg s_root_done "PermitRootLogin = no.\n\nO utilizador '%s' tem chave e pode entrar com sudo." \
  "PermitRootLogin = no.\n\nUser '%s' has a key and can log in with sudo."

_msg s_keys_title "Passo 4 — Autenticação só por chave" "Step 4 — Key-only authentication"
_msg s_keys_what "As passwords podem ser adivinhadas; uma chave privada de 255 bits não.\n\nVou definir:\n\n  PasswordAuthentication no\n  KbdInteractiveAuthentication no\n  PubkeyAuthentication yes\n\nVerifiquei a chave de '%s' antes de continuar. As ligações abertas mantêm-se; só as novas é que passam a exigir chave." \
  "Passwords can be guessed; a 255-bit private key cannot.\n\nI will set:\n\n  PasswordAuthentication no\n  KbdInteractiveAuthentication no\n  PubkeyAuthentication yes\n\nI checked the key for '%s' first. Open sessions stay; only new ones require a key."
_msg s_keys_done "Passwords desativadas. A partir de agora só entra quem tiver chave." \
  "Passwords disabled. From now on only key holders can log in."

_msg s_validate_title "Passo 5 — Validar e proteger a porta" "Step 5 — Validate and protect the port"
_msg s_validate_what "Duas coisas antes de confiar na configuração:\n\n1. 'sshd -t' confirma que a sintaxe está correta. Se falhar, reponho o backup e reinicio com ele.\n2. Se o UFW estiver instalado, aplico 'ufw limit 2222/tcp': limita tentativas repetidas (6 em 30 s) e regista-as." \
  "Two things before trusting the configuration:\n\n1. 'sshd -t' checks the syntax. If it fails I restore the backup and restart with it.\n2. If UFW is installed I apply 'ufw limit 2222/tcp': it throttles repeated attempts (6 in 30s) and logs them."
_msg s_validate_ok "Sintaxe válida (sshd -t).\n%s\nServiço reiniciado." \
  "Valid syntax (sshd -t).\n%s\nService restarted."
_msg s_validate_ok_sim "Sintaxe válida (sshd -t).\n%s\nSimulação: nada foi reiniciado." \
  "Valid syntax (sshd -t).\n%s\nSimulation: nothing was restarted."
_msg s_validate_bad "A configuração NÃO passou no 'sshd -t':\n\n%s" \
  "The configuration FAILED 'sshd -t':\n\n%s"
_msg s_no_restart "Não reiniciei o serviço: o SSH em execução não foi tocado." \
  "I did not restart the service: your running SSH was not touched."
_msg s_rolled_back "Repus a configuração anterior e reiniciei com ela." \
  "I restored the previous configuration and restarted with it."
_msg s_rollback_fail "Não consegui repor o backup sozinho.\nUsa 'Desfazer' ou repõe à mão a partir de:\n%s\n\nLog: %s" \
  "I could not restore the backup automatically.\nUse 'Undo' or restore by hand from:\n%s\n\nLog: %s"
_msg s_validate_firewall_off "UFW não está instalado/ativo — salto a parte da firewall. Podes ativá-lo em Extras." \
  "UFW is not installed/active — skipping the firewall part. You can enable it under Extras."
_msg s_restart_fail_t "O serviço não reiniciou" "Service did not restart"
_msg s_restart_fail_text "O 'sshd -t' passou, mas o serviço não reiniciou.\n\nVê:  systemctl status ssh\nLog:  %s\n\nO backup está em %s e podes repor com a opção Desfazer." \
  "'sshd -t' passed but the service did not restart.\n\nCheck:  systemctl status ssh\nLog:  %s\n\nBackup is in %s and you can restore it with Undo."

_msg s_verify_title "Passo 6 — Configuração ativa" "Step 6 — Active configuration"
_msg s_verify_what "Mostro o que o sshd está mesmo a usar (sshd -T) e quem está à escuta (ss -tulpn). Se a porta efetiva não for %s, algo anterior está a ganhar — normalmente um ficheiro em sshd_config.d." \
  "Here is what sshd is really using (sshd -T) and who is listening (ss -tulpn). If the effective port is not %s, something earlier is winning — usually a file in sshd_config.d."

_msg s_close_title "Passo 7 — Fechar a porta 22" "Step 7 — Close port 22"
_msg s_close_what "Só faças isto depois de entrares pela porta %s numa SEGUNDA janela e confirmares que funciona.\n\nVou remover as regras da porta 22 no UFW. As sessões abertas na 22 não caem, mas as novas deixam de entrar.\n\nPara confirmar, escreve a porta nova: %s" \
  "Only do this after logging in on port %s from a SECOND window and confirming it works.\n\nI will remove the port 22 rules from UFW. Open sessions on 22 stay, new ones stop.\n\nTo confirm, type the new port: %s"
_msg s_close_prompt "Para confirmar que já entras pela porta nova, escreve-a aqui (ex.: %s):" \
  "To confirm you can already log in on the new port, type it here (e.g. %s):"
_msg s_close_bad "Cancelado — o valor não corresponde a %s. A porta 22 continua aberta." \
  "Cancelled — the value does not match %s. Port 22 is still open."
_msg s_close_done "Regras da porta 22 removidas.\nNão feches esta sessão até testares uma ligação nova pela %s." \
  "Port 22 rules removed.\nDo not close this session until you test a new connection on %s."
_msg s_close_noufw "O UFW não está ativo. Não há regras para remover; garante que o router/firewall da cloud também não expõe a 22." \
  "UFW is not active. No rules to remove; make sure your router/cloud firewall does not expose 22 either."

_msg s_all_title "Aplicar tudo (guiado)" "Apply everything (guided)"
_msg s_all_text "Vou executar os passos por ordem, a pedir confirmação em cada um:\n\n  1. Backup\n  2. Porta %s\n  3. Sem root\n  4. Só chave\n  5. Validar + firewall\n  6. Verificar\n  7. Fechar a 22 (só se confirmares)\n\nNo fim mostro um resumo e o que falta fazer à mão." \
  "I will run the steps in order, asking for confirmation on each:\n\n  1. Backup\n  2. Port %s\n  3. No root\n  4. Key only\n  5. Validate + firewall\n  6. Verify\n  7. Close 22 (only if you confirm)\n\nAt the end I show a summary and what is left to do by hand."
_msg s_all_done "Sequência concluída.\n\nFalta a parte que só tu podes fazer:\n  • Testar uma sessão nova: ssh -p %s %s@<servidor>\n  • Se funcionar, fechar a 22 (Passo 7)\n  • Ativar os extras que quiseres (menu → Extras)" \
  "Sequence finished.\n\nThe part only you can do:\n  • Test a new session: ssh -p %s %s@<server>\n  • If it works, close port 22 (Step 7)\n  • Enable the extras you want (menu → Extras)"

_msg confirm_t "Confirmar" "Confirm"
_msg confirm_apply "Aplicar esta alteração agora?" "Apply this change now?"
_msg conflict_t "Ficheiros que se sobrepõem" "Overlapping files"
_msg conflict_text "Encontrei opções em ficheiros que são lidos ANTES do 99-hardening.conf (o primeiro valor ganha):\n\n%s\n\nSem os anular, as minhas opções seriam ignoradas. Posso comentar essas linhas (com backup de cada ficheiro)." \
  "I found options in files read BEFORE 99-hardening.conf (the first value wins):\n\n%s\n\nWithout neutralising them my options would be ignored. I can comment those lines out (backing up each file)."
_msg conflict_fixed "%s linha(s) comentada(s)." "%s line(s) commented out."
_msg conflict_keep "Mantive as linhas como estavam: enquanto o conflito existir, a opção que escrevi não vai ter efeito." \
  "I kept those lines as they were: while the conflict exists the option I wrote will have no effect."

_msg e_title "Extras recomendados" "Recommended extras"
_msg e_text "Todos opcionais. Cada um explica o que faz antes de aplicar." \
  "All optional. Each one explains what it does before applying."
_msg e_ufw "Firewall UFW: negar tudo o que entra" "UFW firewall: deny all incoming"
_msg e_ufw_d "Só a porta SSH e o que abrires ficam acessíveis" "Only the SSH port and what you open stay reachable"
_msg e_fail2ban "Instalar fail2ban (jail sshd)" "Install fail2ban (sshd jail)"
_msg e_fail2ban_d "Bane IPs com tentativas falhadas repetidas" "Bans IPs with repeated failed attempts"
_msg e_updates "Atualizações de segurança automáticas" "Automatic security updates"
_msg e_updates_d "unattended-upgrades instala correções sozinho" "unattended-upgrades installs fixes on its own"
_msg e_tuning "Afinação do sshd" "sshd tuning"
_msg e_tuning_d "MaxAuthTries 3, LoginGraceTime 30, X11 off..." "MaxAuthTries 3, LoginGraceTime 30, X11 off..."
_msg e_allow "AllowUsers (lista de quem pode entrar)" "AllowUsers (who may log in)"
_msg e_allow_d "Fecha o SSH a todos os outros utilizadores" "Closes SSH to every other user"
_msg e_back "Voltar ao menu" "Back to the menu"

_msg ufw_title "Firewall UFW" "UFW firewall"
_msg ufw_what "Vou definir:\n\n  ufw default deny incoming\n  ufw default allow outgoing\n  ufw allow %s/tcp   (SSH)\n\nO SSH é aberto ANTES de ativar a firewall, para não perderes o acesso. Se o UFW já estiver ativo, nada é cortado." \
  "I will set:\n\n  ufw default deny incoming\n  ufw default allow outgoing\n  ufw allow %s/tcp   (SSH)\n\nSSH is opened BEFORE enabling the firewall, so you keep access. If UFW is already active nothing is cut."
_msg ufw_enable_q "Ativar agora o UFW? (recomendado)" "Enable UFW now? (recommended)"
_msg ufw_done "UFW ativo. Entradas: só a %s/tcp e o que abrires." "UFW active. Incoming: only %s/tcp and what you open."
_msg ufw_missing "O UFW não está instalado. Instala com:  sudo apt install ufw" "UFW is not installed. Install with:  sudo apt install ufw"
_msg ufw_other_rules "Atenção: se usas Docker, o Docker abre portas fora do UFW. Confirma com 'ss -tulpn'." \
  "Warning: if you use Docker, Docker opens ports outside UFW. Check with 'ss -tulpn'."

_msg f2b_title "fail2ban" "fail2ban"
_msg f2b_what "O fail2ban lê os logs do SSH e bane temporariamente IPs que falham muitas vezes.\n\nVou instalar (apt), criar /etc/fail2ban/jail.d/sshd.local com:\n\n  port = %s, maxretry = 5, bantime = 1h\n\ne reiniciar o serviço." \
  "fail2ban reads SSH logs and temporarily bans IPs that fail many times.\n\nI will install it (apt), create /etc/fail2ban/jail.d/sshd.local with:\n\n  port = %s, maxretry = 5, bantime = 1h\n\nand restart the service."
_msg f2b_done "fail2ban ativo na porta %s.\nVer bans:  sudo fail2ban-client status sshd" \
  "fail2ban active on port %s.\nSee bans:  sudo fail2ban-client status sshd"
_msg f2b_fail "Não consegui instalar/ativar o fail2ban. Vê:  systemctl status fail2ban" \
  "Could not install/enable fail2ban. Check:  systemctl status fail2ban"

_msg up_title "Atualizações automáticas" "Automatic updates"
_msg up_what "Vou instalar o unattended-upgrades e ativar a instalação automática de atualizações de segurança.\n\nNão reinicia o servidor sozinho; só instala correções." \
  "I will install unattended-upgrades and enable automatic security updates.\n\nIt does not reboot on its own; it only installs fixes."
_msg up_done "Atualizações de segurança automáticas ativas." "Automatic security updates enabled."
_msg up_fail "Não consegui ativar o unattended-upgrades." "Could not enable unattended-upgrades."

_msg tune_title "Afinação do sshd" "sshd tuning"
_msg tune_what "Vou acrescentar ao 99-hardening.conf:\n\n  MaxAuthTries 3            (3 tentativas por ligação)\n  LoginGraceTime 30         (30 s para autenticar)\n  X11Forwarding no          (sem gráficos por SSH)\n  ClientAliveInterval 300   (deteta ligações mortas)\n  ClientAliveCountMax 2" \
  "I will add to 99-hardening.conf:\n\n  MaxAuthTries 3            (3 attempts per connection)\n  LoginGraceTime 30         (30s to authenticate)\n  X11Forwarding no          (no X11 over SSH)\n  ClientAliveInterval 300   (drops dead connections)\n  ClientAliveCountMax 2"
_msg tune_done "Afinação aplicada e validada." "Tuning applied and validated."

_msg allow_title "AllowUsers" "AllowUsers"
_msg allow_what "Ao definir AllowUsers, só os nomes listados conseguem entrar por SSH. Todos os outros são recusados, mesmo com chave válida.\n\nEscreve os utilizadores separados por espaços.\nUtilizador(es) atual(is): %s" \
  "With AllowUsers only the listed names can log in over SSH. Everyone else is refused, even with a valid key.\n\nType the users separated by spaces.\nCurrent user(s): %s"
_msg allow_bad "Utilizador(es) inexistente(s): %s\nNada foi alterado." "Unknown user(s): %s\nNothing was changed."
_msg allow_done "AllowUsers = %s\nConfirma numa sessão nova antes de fechar esta." "AllowUsers = %s\nConfirm in a new session before closing this one."

_msg undo_title "Desfazer" "Undo"
_msg undo_what "Vou repor a configuração original:\n\n  • restaurar o sshd_config do último backup\n  • remover o 99-hardening.conf\n  • remover o override do ssh.socket (se existir)\n  • validar e reiniciar\n\nO fail2ban e o UFW não são desinstalados (podes removê-los com apt)." \
  "I will restore the original configuration:\n\n  • restore sshd_config from the last backup\n  • remove 99-hardening.conf\n  • remove the ssh.socket override (if any)\n  • validate and restart\n\nfail2ban and UFW are not uninstalled (remove them with apt)."
_msg undo_none "Não encontrei backups em %s. Nada a repor." "No backups found in %s. Nothing to restore."
_msg undo_done "Configuração original reposta.\nBackup usado: %s" "Original configuration restored.\nBackup used: %s"
_msg undo_fail "O sshd -t falhou depois de repor o backup:\n\n%s\n\nVê o log: %s" "sshd -t failed after restoring the backup:\n\n%s\n\nSee the log: %s"
_msg undo_prev "O estado anterior a este desfazer ficou guardado em:\n%s" \
  "The state before this undo was saved in:\n%s"

_msg st_title "Estado do SSH" "SSH status"
_msg st_summary "%s verificações: %s OK, %s em falta, %s avisos." "%s checks: %s OK, %s missing, %s warnings."
_msg st_all_ok "Tudo em ordem. Bom trabalho." "Everything is in order. Good job."
_msg st_fix "Corre 'Aplicar tudo' ou os passos em falta no menu." "Run 'Apply everything' or the missing steps in the menu."
_msg st_dropin "Ficheiro 99-hardening.conf" "99-hardening.conf file"
_msg st_port "Porta SSH efetiva é %s" "Effective SSH port is %s"
_msg st_port_bad "Porta SSH efetiva é %s (esperado %s)" "Effective SSH port is %s (expected %s)"
_msg st_root "Login de root desativado" "Root login disabled"
_msg st_root_bad "Login de root permitido (%s)" "Root login allowed (%s)"
_msg st_pass "Passwords desativadas" "Passwords disabled"
_msg st_pass_bad "Passwords aceites (%s)" "Passwords accepted (%s)"
_msg st_kbd "Autenticação interativa desativada" "Keyboard-interactive disabled"
_msg st_kbd_bad "Autenticação interativa ativa (%s)" "Keyboard-interactive active (%s)"
_msg st_pubkey "Autenticação por chave ativa" "Public key authentication on"
_msg st_pubkey_bad "Autenticação por chave desativada" "Public key authentication off"
_msg st_syntax "Sintaxe do sshd válida" "sshd syntax valid"
_msg st_syntax_bad "Sintaxe do sshd com erros" "sshd syntax errors"
_msg st_noroot "%s: não verificável sem root" "%s: cannot check without root"
_msg st_syntax_noroot "Sintaxe do sshd: não verificável sem root" "sshd syntax: cannot check without root"
_msg st_noroot_hint "Corre este comando como root para verificares a configuração completa: sudo ./sshield.sh --status" \
  "Run this command as root for the full check: sudo ./sshield.sh --status"
_msg st_ufw "UFW ativo, regra para %s" "UFW active, rule for %s"
_msg st_ufw_partial "UFW ativo mas sem regra para %s" "UFW active but no rule for %s"
_msg st_ufw_off "UFW inativo (firewall não protege)" "UFW inactive (firewall is not protecting)"
_msg st_f2b "fail2ban ativo" "fail2ban active"
_msg st_f2b_bad "fail2ban não ativo" "fail2ban not active"
_msg st_up "Atualizações automáticas ativas" "Automatic updates enabled"
_msg st_up_bad "Atualizações automáticas em falta" "Automatic updates missing"
_msg st_socket "ssh.socket com override para %s" "ssh.socket overridden to %s"
_msg st_socket_bad "ssh.socket ativo sem override (Port seria ignorado)" "ssh.socket active without override (Port would be ignored)"
_msg st_socket_off "ssh.socket não usado (modo clássico do sshd)" "ssh.socket not used (classic sshd mode)"
_msg st_key "Chave SSH de %s presente" "SSH key for %s present"
_msg st_key_bad "Sem chave SSH para %s — não desatives passwords" "No SSH key for %s — do not disable passwords"
_msg st_reading "A ler a configuração (pode pedir sudo)..." "Reading the configuration (may require sudo)..."

_msg log_note "Log: %s" "Log: %s"
_msg restarting "A reiniciar o SSH..." "Restarting SSH..."
_msg ok_done "Concluído." "Done."
_msg cancelled "Cancelado. Nada foi alterado." "Cancelled. Nothing was changed."

# -----------------------------------------------------------------------------
# Utilitários
# -----------------------------------------------------------------------------
log() {
  local m
  m="[$(date '+%Y-%m-%d %H:%M:%S')] $*"
  printf '%s\n' "$m" >> "$LOGFILE" 2>/dev/null || true
  if [ "$VERBOSE" = "1" ]; then printf '%s\n' "$m" >&2; fi
}

have() { command -v "$1" >/dev/null 2>&1; }

pause() {
  [ -t 0 ] || return 0
  printf '\n%s ' "$(t b_continue)"
  read -r _ || true
}

# Executa um comando de sistema, exceto em simulação.
sys() {
  if $DRY_RUN; then
    log "DRY-RUN: $*"
    return 0
  fi
  log "EXEC: $*"
  "$@"
}

sys_sh() {
  if $DRY_RUN; then
    log "DRY-RUN: sh -c $*"
    return 0
  fi
  log "EXEC: sh -c $*"
  sh -c "$*"
}

# -----------------------------------------------------------------------------
# Interface
# -----------------------------------------------------------------------------
choose_ui() {
  if [ ! -t 0 ] || [ ! -t 1 ]; then UI="text"; return; fi
  case "${TERM:-dumb}" in dumb) UI="text"; return;; esac
  if have whiptail; then UI="whiptail"
  elif have dialog; then UI="dialog"
  else UI="text"; fi
}

ui_menu() { # title text "key|Label|Description"...
  local title="$1" text="$2"; shift 2
  local -a keys=() labels=() descs=() args=()
  local it rest ans i n
  for it in "$@"; do
    keys+=("${it%%|*}")
    rest="${it#*|}"
    labels+=("${rest%%|*}")
    descs+=("${rest#*|}")
  done
  if [ "$UI" = "whiptail" ] || [ "$UI" = "dialog" ]; then
    for i in "${!keys[@]}"; do args+=("${labels[$i]}" "${descs[$i]}"); done
    if [ "$UI" = "whiptail" ]; then
      ans="$(whiptail --title "$title" --menu "$text" 26 82 16 "${args[@]}" 3>&1 1>&2 2>&3)" || return 1
    else
      ans="$(dialog --title "$title" --menu "$text" 26 82 16 "${args[@]}" 3>&1 1>&2 2>&3)" || return 1
    fi
    for i in "${!keys[@]}"; do
      if [ "${labels[$i]}" = "$ans" ]; then printf '%s' "${keys[$i]}"; return 0; fi
    done
    return 0
  fi
  printf '\n\033[1m== %s ==\033[0m\n%s\n\n' "$title" "$text" >&2
  for i in "${!keys[@]}"; do
    printf '  %2d) %-36s %s\n' "$((i + 1))" "${labels[$i]}" "${descs[$i]}" >&2
  done
  printf '> ' >&2
  read -r ans || return 1
  [ -n "$ans" ] || return 0
  if [ "$ans" = "l" ] || [ "$ans" = "L" ]; then printf 'lang'; return 0; fi
  if [[ "$ans" =~ ^[0-9]+$ ]]; then
    n=$((ans))
    if [ "$n" -eq 0 ]; then printf 'exit'; return 0; fi
    if [ "$n" -ge 1 ] && [ "$n" -le "${#keys[@]}" ]; then printf '%s' "${keys[$((n - 1))]}"; fi
  fi
}

ui_msgbox() { # title text
  local title="$1" text="$2"
  if [ "$UI" = "whiptail" ]; then
    whiptail --title "$title" --msgbox "$text" 22 80
  elif [ "$UI" = "dialog" ]; then
    dialog --title "$title" --msgbox "$text" 22 80
  else
    printf '\n\033[1m-- %s --\033[0m\n%s\n' "$title" "$text"
    pause
  fi
}

ui_textbox() { # title text
  local title="$1" text="$2" f
  f="$(mktemp 2>/dev/null || echo "/tmp/sshield.$$.txt")"
  printf '%s\n' "$text" > "$f"
  if [ "$UI" = "whiptail" ]; then
    whiptail --title "$title" --scrolltext --textbox "$f" 30 100
  elif [ "$UI" = "dialog" ]; then
    dialog --title "$title" --textbox "$f" 30 100
  else
    printf '\n\033[1m===== %s =====\033[0m\n%s\n' "$title" "$text"
    pause
  fi
  rm -f "$f"
}

ui_yesno() { # title text [no]
  local title="$1" text="$2" def="${3:-yes}" ans
  if [ "$UI" = "whiptail" ]; then
    whiptail --title "$title" --yesno "$text" 20 80
    return $?
  elif [ "$UI" = "dialog" ]; then
    dialog --title "$title" --yesno "$text" 20 80
    return $?
  fi
  if [ "$def" = "no" ]; then
    printf '\n\033[1m%s\033[0m\n%s [s/N] ' "$title" "$text"
  else
    printf '\n\033[1m%s\033[0m\n%s [S/n] ' "$title" "$text"
  fi
  read -r ans || return 1
  ans="${ans:-$def}"
  case "$ans" in s|S|y|Y|sim|yes) return 0;; *) return 1;; esac
}

ui_input() { # title prompt default
  local title="$1" prompt="$2" def="${3:-}" ans
  if [ "$UI" = "whiptail" ]; then
    whiptail --title "$title" --inputbox "$prompt" 12 80 "$def" 3>&1 1>&2 2>&3
    return $?
  elif [ "$UI" = "dialog" ]; then
    dialog --title "$title" --inputbox "$prompt" 12 80 "$def" 3>&1 1>&2 2>&3
    return $?
  fi
  printf '\n\033[1m%s\033[0m\n%s [%s]: ' "$title" "$prompt" "$def" >&2
  read -r ans || return 1
  [ -n "$ans" ] || ans="$def"
  printf '%s' "$ans"
}

# -----------------------------------------------------------------------------
# Deteção do sistema
# -----------------------------------------------------------------------------
DISTRO_ID="unknown"; DISTRO_LIKE=""; DISTRO_NAME="unknown"; SUPPORTED=0

detect_distro() {
  if $DRY_RUN; then
    DISTRO_ID="ubuntu"; DISTRO_LIKE="debian"; DISTRO_NAME="Ubuntu 24.04 LTS (simulado)"; SUPPORTED=1
    return
  fi
  if [ -r /etc/os-release ]; then
    # shellcheck disable=SC1091
    . /etc/os-release
    DISTRO_ID="${ID:-unknown}"
    DISTRO_LIKE="${ID_LIKE:-}"
    DISTRO_NAME="${PRETTY_NAME:-$DISTRO_ID}"
  fi
  case "$DISTRO_ID $DISTRO_LIKE" in
    *ubuntu*|*debian*) SUPPORTED=1;;
    *) SUPPORTED=0;;
  esac
}

sshd_binary() {
  if have sshd; then command -v sshd
  elif [ -x /usr/sbin/sshd ]; then printf '/usr/sbin/sshd'
  else return 1; fi
}

sshd_present() { sshd_binary >/dev/null 2>&1; }

# Valor efetivo de uma opção (o que o sshd vai mesmo usar).
sshd_effective() { # key
  local bin
  bin="$(sshd_binary)" || return 1
  "$bin" -T 2>/dev/null | awk -v k="$1" 'tolower($1)==tolower(k){ $1=""; sub(/^[ \t]+/,""); print; exit }'
}

sim_effective() { # key  (usado no --dry-run)
  local k="$1" f v
  for f in "$DROPIN" "$SSHD_CONFIG"; do
    [ -f "$f" ] || continue
    v="$(awk -v k="$k" 'tolower($1)==tolower(k) && $1 !~ /^#/ { $1=""; sub(/^[ \t]+/,""); print; exit }' "$f")"
    [ -n "$v" ] && { printf '%s' "$v"; return 0; }
  done
  return 0
}

effective() {
  if $DRY_RUN; then sim_effective "$1"; else sshd_effective "$1"; fi
}

is_socket_activated() {
  if $DRY_RUN; then return 1; fi
  have systemctl || return 1
  systemctl is-enabled ssh.socket >/dev/null 2>&1 && return 0
  systemctl is-active ssh.socket >/dev/null 2>&1 && return 0
  return 1
}

detect_admin_user() {
  local u="${SUDO_USER:-}"
  if [ -z "$u" ] || [ "$u" = "root" ]; then u=""; fi
  if [ -z "$u" ] && ! $DRY_RUN; then
    u="$(awk -F: '$3 >= 1000 && $3 < 65534 { print $1; exit }' /etc/passwd 2>/dev/null)"
  fi
  if [ -z "$u" ]; then u="ubuntu"; fi
  if $DRY_RUN; then printf 'ubuntu'; else printf '%s' "$u"; fi
}

user_home() {
  local h
  h="$(getent passwd "$1" 2>/dev/null | cut -d: -f6)"
  [ -n "$h" ] || h="/home/$1"
  printf '%s' "$h"
}

key_path() {
  local home
  home="$(user_home "$1")"
  if $DRY_RUN; then home="$SIM_ROOT$home"; fi
  printf '%s/.ssh/authorized_keys' "$home"
}

user_has_key() { # user
  local f
  f="$(key_path "$1")"
  [ -s "$f" ] || return 1
  grep -qE '^[[:space:]]*(ssh-(rsa|ed25519|dss)|ecdsa-sha2-|sk-(ssh-ed25519|ecdsa-sha2-nistp256))' "$f"
}

# -----------------------------------------------------------------------------
# Ficheiros de configuração
# -----------------------------------------------------------------------------
ensure_dirs() {
  if ! mkdir -p "$BACKUP_DIR" 2>/dev/null; then log "ERRO: não criei $BACKUP_DIR"; return 1; fi
  if ! mkdir -p "$DROPIN_DIR" 2>/dev/null; then log "ERRO: não criei $DROPIN_DIR"; return 1; fi
  chmod 700 "$BACKUP_DIR" 2>/dev/null || true
}

# Copia o estado atual: sshd_config, sshd_config.d inteiro e override do socket.
snapshot() { # dir
  local dir="$1"
  mkdir -p "$dir" || return 1
  if [ -f "$SSHD_CONFIG" ]; then cp -a "$SSHD_CONFIG" "$dir/sshd_config" || return 1; fi
  if [ -d "$DROPIN_DIR" ]; then cp -a "$DROPIN_DIR" "$dir/sshd_config.d" || return 1; fi
  if [ -f "$SOCKET_CONF" ]; then cp -a "$SOCKET_CONF" "$dir/99-sshield.socket.conf" || return 1; fi
  return 0
}

ensure_backup() {
  if [ -n "$BK_DIR" ] && [ -d "$BK_DIR" ]; then return 0; fi
  local dir
  dir="$BACKUP_DIR/$(date '+%Y%m%d-%H%M%S')"
  if ! snapshot "$dir"; then rm -rf "$dir"; return 1; fi
  BK_DIR="$dir"
  printf '%s\n' "$(basename "$dir")" > "$BACKUP_DIR/latest" 2>/dev/null || true
  log "backup criado em $BK_DIR"
}

# Repõe um snapshot (usado pelo rollback e pelo desfazer).
restore_snapshot() { # dir
  local dir="$1" rc=0
  [ -d "$dir" ] || return 1
  if [ -f "$dir/sshd_config" ]; then cp -a "$dir/sshd_config" "$SSHD_CONFIG" || rc=1; fi
  if [ -d "$dir/sshd_config.d" ]; then
    mkdir -p "$DROPIN_DIR" || return 1
    cp -a "$dir/sshd_config.d/." "$DROPIN_DIR/" || rc=1
    # um drop-in criado depois do snapshot não deve sobreviver ao restore
    [ -f "$dir/sshd_config.d/$(basename "$DROPIN")" ] || rm -f "$DROPIN"
  fi
  if [ -f "$dir/99-sshield.socket.conf" ]; then
    cp -a "$dir/99-sshield.socket.conf" "$SOCKET_CONF" 2>/dev/null || true
  else
    rm -f "$SOCKET_CONF"
  fi
  sys systemctl daemon-reload >/dev/null 2>&1 || true
  return "$rc"
}

# Escreve um ficheiro, guardando uma vez a versão anterior em $BACKUP_DIR.
put_file() { # destino conteudo
  local dest="$1" data="$2" keep
  if [ -f "$dest" ] && [ "$(cat "$dest" 2>/dev/null)" = "$data" ]; then return 0; fi
  ensure_dirs 2>/dev/null || true
  if [ -f "$dest" ]; then
    keep="$BACKUP_DIR/$(basename "$dest").orig"
    [ -f "$keep" ] || cp -a "$dest" "$keep" 2>/dev/null || true
  fi
  printf '%s' "$data" > "$dest" || return 1
  log "escrito $dest"
}

# Garante que o sshd_config inclui sshd_config.d/*.conf (senão o drop-in é ignorado).
ensure_include() {
  [ -f "$SSHD_CONFIG" ] || return 1
  if grep -qiE '^[[:space:]]*Include[[:space:]]+.*sshd_config\.d' "$SSHD_CONFIG" 2>/dev/null; then
    return 0
  fi
  ensure_backup || return 1
  local tmp
  tmp="$(mktemp 2>/dev/null || echo "$SSHD_CONFIG.tmp.$$")"
  if ! {
    printf '# SSHield: inclui os ficheiros de sshd_config.d\n'
    printf 'Include /etc/ssh/sshd_config.d/*.conf\n\n'
    cat "$SSHD_CONFIG"
  } > "$tmp"; then
    rm -f "$tmp"; return 1
  fi
  if ! cat "$tmp" > "$SSHD_CONFIG"; then rm -f "$tmp"; return 1; fi
  rm -f "$tmp"
  log "Include adicionado a $SSHD_CONFIG"
}

dropin_init() {
  [ -f "$DROPIN" ] && return 0
  ensure_dirs || return 1
  ensure_include || return 1
  if ! {
    printf '# SSHield %s — endurecimento SSH / SSH hardening\n' "$VERSION"
    printf '# Autor: %s\n' "$AUTHOR"
    printf '# Gerado: %s\n' "$(date '+%Y-%m-%d %H:%M:%S')"
    printf '# Backup do original: %s\n' "$BACKUP_DIR"
    printf '# Reverter: sudo ./sshield.sh  →  Desfazer\n\n'
  } > "$DROPIN"; then
    return 1
  fi
  chmod 644 "$DROPIN" 2>/dev/null || true
  log "criado $DROPIN"
}

file_set_key() { # file key value
  local f="$1" k="$2" v="$3" tmp
  [ -f "$f" ] || { printf '%s\n' "$k $v" > "$f"; return 0; }
  tmp="$(mktemp 2>/dev/null || echo "$f.tmp.$$")"
  awk -v K="$k" -v V="$v" '
    BEGIN { done = 0 }
    {
      low = tolower($0)
      pat = "^[ \t]*#?[ \t]*" tolower(K) "([ \t]|$)"
      if (low ~ pat) {
        if (!done) { printf "%s %s\n", K, V; done = 1 }
        next
      }
      print
    }
    END { if (!done) printf "%s %s\n", K, V }
  ' "$f" > "$tmp" || { rm -f "$tmp"; return 1; }
  cat "$tmp" > "$f" && rm -f "$tmp"
}

dropin_set() { # key value
  dropin_init || return 1
  file_set_key "$DROPIN" "$1" "$2"
}

# Ficheiros lidos antes do nosso (o primeiro valor ganha).
earlier_conflicts() { # key
  local key="$1" out="" f name
  if [ -d "$DROPIN_DIR" ]; then
    for f in "$DROPIN_DIR"/*.conf; do
      [ -e "$f" ] || continue
      name="$(basename "$f")"
      [ "$name" = "99-hardening.conf" ] && break
      if grep -qiE "^[[:space:]]*${key}[[:space:]]" "$f" 2>/dev/null; then
        out="${out}  • ${f}"$'\n'
      fi
    done
  fi
  local ln
  ln="$(main_conflict_line "$key")"
  if [ -n "$ln" ]; then
    out="${out}  • ${SSHD_CONFIG} (linha ${ln})"$'\n'
  fi
  printf '%s' "$out"
}

# Linha do sshd_config principal que ganha ao Include (antes dele), se existir.
main_conflict_line() { # key
  [ -f "$SSHD_CONFIG" ] || return 0
  awk -v K="$1" '
    BEGIN { inc = 0 }
    {
      low = tolower($0)
      if (inc == 0 && low ~ /^[ \t]*include[ \t]/) inc = NR
      pat = "^[ \t]*" tolower(K) "([ \t]|$)"
      if (low ~ pat && (inc == 0 || NR < inc)) { print NR; exit }
    }' "$SSHD_CONFIG"
}

neutralize_conflicts() { # key
  local key="$1" f n=0
  ensure_backup || return 1
  if [ -d "$DROPIN_DIR" ]; then
    for f in "$DROPIN_DIR"/*.conf; do
      [ -e "$f" ] || continue
      [ "$(basename "$f")" = "99-hardening.conf" ] && break
      if grep -qiE "^[[:space:]]*${key}[[:space:]]" "$f" 2>/dev/null; then
        sed -i -E "s/^([[:space:]]*)(${key}[[:space:]])/\1# SSHield (anulado): \2/I" "$f" 2>/dev/null && n=$((n + 1))
        log "anulado $key em $f"
      fi
    done
  fi
  local ln
  ln="$(main_conflict_line "$key")"
  if [ -n "$ln" ]; then
    sed -i -E "${ln}s/^([[:space:]]*)(${key}[[:space:]])/\1# SSHield (anulado): \2/I" "$SSHD_CONFIG" 2>/dev/null && n=$((n + 1))
    log "anulado $key em $SSHD_CONFIG linha $ln"
  fi
  printf '%s' "$n"
}

check_conflicts() { # key -> 0 sem conflitos ou resolvidos; 1 se o utilizador recusar
  local key="$1" list n
  list="$(earlier_conflicts "$key")"
  [ -n "$list" ] || return 0
  ui_yesno "$(t conflict_t)" "$(t conflict_text "$list")" || return 1
  n="$(neutralize_conflicts "$key")" || return 1
  ui_msgbox "$(t conflict_t)" "$(t conflict_fixed "$n")"
  return 0
}

# -----------------------------------------------------------------------------
# Serviço e firewall
# -----------------------------------------------------------------------------
sshd_test() {
  if $DRY_RUN; then log "DRY-RUN: sshd -t"; return 0; fi
  local bin
  bin="$(sshd_binary)" || return 2
  "$bin" -t 2>&1
}

restart_ssh() {
  if $DRY_RUN; then log "DRY-RUN: restart ssh"; return 0; fi
  if have systemctl; then
    systemctl restart ssh 2>/dev/null || systemctl restart sshd 2>/dev/null || return 1
  elif have service; then
    service ssh restart 2>/dev/null || return 1
  else
    return 1
  fi
}

# Aplica a configuração: ssh.socket em modo socket, senão reinicia o sshd.
reload_ssh() {
  if is_socket_activated; then sys systemctl restart ssh.socket
  else restart_ssh; fi
}

# Repõe o último snapshot e volta a pôr o SSH a funcionar. 0 = recuperado.
rollback_ssh() { # motivo
  log "rollback: $1"
  restore_snapshot "$BK_DIR" || { log "rollback: sem backup para repor"; return 1; }
  local out rc=0
  out="$(sshd_test)" || rc=$?
  if [ "$rc" -ne 0 ]; then log "rollback: sshd -t continua a falhar: $out"; return 1; fi
  if ! reload_ssh; then log "rollback: o serviço não reiniciou"; return 1; fi
  log "rollback concluído"
}

# Mostra a falha do sshd -t e diz o que ficou reposto.
fail_after_change() { # titulo saida
  local extra
  if rollback_ssh "$1"; then extra="$(t s_rolled_back)"
  else extra="$(t s_rollback_fail "$BK_DIR" "$LOGFILE")"; fi
  ui_msgbox "$1" "$(t s_validate_bad "$2")"$'\n\n'"$extra"
}

# Valida o que está no disco e aplica; se alguma coisa falhar, repõe o snapshot.
commit_ssh() { # titulo
  local out rc=0 extra
  out="$(sshd_test)" || rc=$?
  if [ "$rc" -ne 0 ]; then fail_after_change "$1" "$out"; return 1; fi
  if reload_ssh; then return 0; fi
  if rollback_ssh "reinício falhou"; then extra="$(t s_rolled_back)"
  else extra="$(t s_rollback_fail "$BK_DIR" "$LOGFILE")"; fi
  ui_msgbox "$(t s_restart_fail_t)" "$(t s_restart_fail_text "$LOGFILE" "$BK_DIR")"$'\n\n'"$extra"
  return 1
}

ufw_installed() { have ufw; }

ufw_active() {
  if $DRY_RUN; then return 1; fi
  ufw_installed || return 1
  ufw status 2>/dev/null | grep -qi '^Status: active'
}

ufw_has_rule() { # port
  if $DRY_RUN; then return 1; fi
  ufw status 2>/dev/null | grep -qE "^$1(/tcp)?[[:space:]]"
}

# -----------------------------------------------------------------------------
# Passos
# -----------------------------------------------------------------------------
step_backup() {
  ui_msgbox "$(t s_backup_title)" "$(t s_backup_what "$SSHD_CONFIG" "$DROPIN_DIR" "$DROPIN")"
  if ! ui_yesno "$(t confirm_t)" "$(t confirm_apply)"; then ui_msgbox "$(t confirm_t)" "$(t cancelled)"; return 1; fi
  if ! ensure_backup; then ui_msgbox "$(t s_backup_title)" "$(t s_backup_err)"; return 1; fi
  if ! dropin_init; then ui_msgbox "$(t s_backup_title)" "$(t s_backup_err)"; return 1; fi
  ui_msgbox "$(t s_backup_title)" "$(t s_backup_done "$BK_DIR" "$DROPIN")"
  return 0
}

step_port() {
  ui_msgbox "$(t s_port_title)" "$(t s_port_what)"
  if ! ui_yesno "$(t confirm_t)" "$(t confirm_apply)"; then ui_msgbox "$(t confirm_t)" "$(t cancelled)"; return 1; fi
  ensure_backup || { ui_msgbox "$(t s_port_title)" "$(t s_port_err "$LOGFILE")"; return 1; }
  dropin_init || { ui_msgbox "$(t s_port_title)" "$(t s_port_err "$LOGFILE")"; return 1; }

  # firewall primeiro: nunca cortar a ligação
  if ufw_active && ! ufw_has_rule "$SSH_PORT"; then
    if ! sys ufw allow "$SSH_PORT/tcp"; then
      log "abortado: UFW não aceitou allow $SSH_PORT/tcp"
      ui_msgbox "$(t s_port_title)" "$(t s_port_err "$LOGFILE")"
      return 1
    fi
  fi

  if ! file_set_key "$DROPIN" "Port" "$SSH_PORT"; then
    rollback_ssh "não escrevi $DROPIN" || true
    ui_msgbox "$(t s_port_title)" "$(t s_port_err "$LOGFILE")"
    return 1
  fi

  local socket_mode="no"
  if is_socket_activated; then
    socket_mode="yes"
    sys mkdir -p "$SOCKET_DIR" || true
    if ! put_file "$SOCKET_CONF" "[Socket]
# SSHield: porta SSH
ListenStream=
ListenStream=$SSH_PORT
"; then
      rollback_ssh "não escrevi $SOCKET_CONF" || true
      ui_msgbox "$(t s_port_title)" "$(t s_port_err "$LOGFILE")"
      return 1
    fi
    sys systemctl daemon-reload || true
  fi

  if ! commit_ssh "$(t s_port_title)"; then return 1; fi

  local smsg
  if [ "$socket_mode" = yes ]; then smsg="$(t s_port_socket_yes)"; else smsg="$(t s_port_socket_no)"; fi
  ui_msgbox "$(t s_port_title)" "$(t s_port_done "$SSH_PORT" "$smsg" "$SSH_PORT" "$ADMIN_USER")"
  return 0
}

step_root() {
  local kp
  kp="$(key_path "$ADMIN_USER")"
  ui_msgbox "$(t s_root_title)" "$(t s_root_what "$ADMIN_USER")"
  if ! user_has_key "$ADMIN_USER"; then
    ui_msgbox "$(t no_key_t)" "$(t no_key_text "$ADMIN_USER" "$kp" "$ADMIN_USER")"
    return 1
  fi
  if ! ui_yesno "$(t confirm_t)" "$(t confirm_apply)"; then ui_msgbox "$(t confirm_t)" "$(t cancelled)"; return 1; fi
  ensure_backup || return 1
  if ! dropin_set "PermitRootLogin" "no"; then ui_msgbox "$(t s_root_title)" "$(t s_write_err "$LOGFILE")"; return 1; fi
  if ! check_conflicts "PermitRootLogin"; then ui_msgbox "$(t conflict_t)" "$(t conflict_keep)"; return 1; fi
  ui_msgbox "$(t s_root_title)" "$(t s_root_done "$ADMIN_USER")"
  return 0
}

step_keys() {
  local kp
  kp="$(key_path "$ADMIN_USER")"
  ui_msgbox "$(t s_keys_title)" "$(t s_keys_what "$ADMIN_USER")"
  if ! user_has_key "$ADMIN_USER"; then
    ui_msgbox "$(t no_key_t)" "$(t no_key_text "$ADMIN_USER" "$kp" "$ADMIN_USER")"
    return 1
  fi
  if ! ui_yesno "$(t confirm_t)" "$(t confirm_apply)"; then ui_msgbox "$(t confirm_t)" "$(t cancelled)"; return 1; fi
  ensure_backup || return 1
  if ! dropin_set "PasswordAuthentication" "no"; then ui_msgbox "$(t s_keys_title)" "$(t s_write_err "$LOGFILE")"; return 1; fi
  if ! dropin_set "KbdInteractiveAuthentication" "no" \
    || ! dropin_set "ChallengeResponseAuthentication" "no" \
    || ! dropin_set "PubkeyAuthentication" "yes"; then
    ui_msgbox "$(t s_keys_title)" "$(t s_write_err "$LOGFILE")"
    return 1
  fi
  if ! check_conflicts "PasswordAuthentication"; then ui_msgbox "$(t conflict_t)" "$(t conflict_keep)"; return 1; fi
  ui_msgbox "$(t s_keys_title)" "$(t s_keys_done)"
  return 0
}

step_validate() {
  ui_msgbox "$(t s_validate_title)" "$(t s_validate_what)"
  if ! ui_yesno "$(t confirm_t)" "$(t confirm_apply)"; then ui_msgbox "$(t confirm_t)" "$(t cancelled)"; return 1; fi

  local out rc=0 note
  out="$(sshd_test)" || rc=$?
  if [ "$rc" -ne 0 ]; then
    ui_msgbox "$(t s_validate_title)" "$(t s_validate_bad "$out")"$'\n\n'"$(t s_no_restart)"
    return 1
  fi

  if ufw_active; then
    # limit já inclui o allow; sem regra prévia ambas são necessárias
    if sys ufw limit "$SSH_PORT/tcp"; then
      note="UFW: limit $SSH_PORT/tcp"
    else
      log "aviso: 'ufw limit $SSH_PORT/tcp' falhou; a aplicar allow"
      sys ufw allow "$SSH_PORT/tcp" || log "aviso: UFW não aceitou allow $SSH_PORT/tcp"
      note="UFW: allow $SSH_PORT/tcp"
    fi
  else
    note="$(t s_validate_firewall_off)"
  fi

  if ! reload_ssh; then
    ui_msgbox "$(t s_restart_fail_t)" "$(t s_restart_fail_text "$LOGFILE" "$BK_DIR")"
    return 1
  fi
  if $DRY_RUN; then
    ui_msgbox "$(t s_validate_title)" "$(t s_validate_ok_sim "$note")"
  else
    ui_msgbox "$(t s_validate_title)" "$(t s_validate_ok "$note")"
  fi
  return 0
}

step_verify() {
  local port root_login pass kbd pubkey socket_line listen
  port="$(effective Port)"; root_login="$(effective PermitRootLogin)"
  pass="$(effective PasswordAuthentication)"; kbd="$(effective KbdInteractiveAuthentication)"
  pubkey="$(effective PubkeyAuthentication)"
  if is_socket_activated; then socket_line="$(t s_port_socket_yes)"; else socket_line="$(t s_port_socket_no)"; fi
  if $DRY_RUN; then
    listen="(simulado)"
  elif have ss; then
    listen="$(ss -tulpn 2>/dev/null | grep -E ':(22|'"$SSH_PORT"')\b' || true)"
  elif have netstat; then
    listen="$(netstat -tulpn 2>/dev/null | grep -E ':(22|'"$SSH_PORT"')\b' || true)"
  else
    listen="(ss/netstat não encontrado)"
  fi

  local body
  body="$(t s_verify_what "$SSH_PORT")"$'\n\n'
  body+="  Port                      = ${port:-?}"$'\n'
  body+="  PermitRootLogin           = ${root_login:-?}"$'\n'
  body+="  PasswordAuthentication    = ${pass:-?}"$'\n'
  body+="  KbdInteractiveAuth        = ${kbd:-?}"$'\n'
  body+="  PubkeyAuthentication      = ${pubkey:-?}"$'\n'
  body+="  socket                    = ${socket_line}"$'\n\n'
  body+="Portas em escuta / listening:"$'\n'
  body+="${listen:-  (nenhuma)}"$'\n\n'
  body+="$(t log_note "$LOGFILE")"
  ui_textbox "$(t s_verify_title)" "$body"
  return 0
}

step_close22() {
  ui_msgbox "$(t s_close_title)" "$(t s_close_what "$SSH_PORT" "$SSH_PORT")"
  local ans
  ans="$(ui_input "$(t s_close_title)" "$(t s_close_prompt "$SSH_PORT")" "")" || return 1
  if [ "$ans" != "$SSH_PORT" ]; then
    ui_msgbox "$(t s_close_title)" "$(t s_close_bad "$SSH_PORT")"
    return 1
  fi

  if ! ufw_active; then
    ui_msgbox "$(t s_close_title)" "$(t s_close_noufw)"
    return 0
  fi
  if ! ui_yesno "$(t confirm_t)" "$(t confirm_apply)"; then ui_msgbox "$(t confirm_t)" "$(t cancelled)"; return 1; fi

  if ufw_has_rule 22; then
    sys ufw delete allow 22/tcp || true
    sys ufw delete limit 22/tcp || true
    sys ufw delete allow 22 || true
    sys ufw delete limit 22 || true
    log "regras da porta 22 removidas"
  else
    log "sem regras da porta 22 no ufw"
  fi
  ui_msgbox "$(t s_close_title)" "$(t s_close_done "$SSH_PORT")"
  return 0
}

apply_all() {
  ui_msgbox "$(t s_all_title)" "$(t s_all_text "$SSH_PORT")"
  if ! ui_yesno "$(t confirm_t)" "$(t confirm_apply)"; then ui_msgbox "$(t confirm_t)" "$(t cancelled)"; return 1; fi
  step_backup || return 1
  step_port || return 1
  step_root || return 1
  step_keys || return 1
  step_validate || return 1
  step_verify || true
  step_close22 || true
  ui_msgbox "$(t s_all_title)" "$(t s_all_done "$SSH_PORT" "$ADMIN_USER")"
  return 0
}

# -----------------------------------------------------------------------------
# Extras
# -----------------------------------------------------------------------------
extra_ufw() {
  if ! ufw_installed; then ui_msgbox "$(t ufw_title)" "$(t ufw_missing)"; return 1; fi
  ui_msgbox "$(t ufw_title)" "$(t ufw_what "$SSH_PORT")"
  if ! ui_yesno "$(t confirm_t)" "$(t confirm_apply)"; then ui_msgbox "$(t confirm_t)" "$(t cancelled)"; return 1; fi
  sys ufw allow "$SSH_PORT/tcp" || true
  sys ufw default deny incoming || true
  sys ufw default allow outgoing || true
  if ufw_active; then
    log "ufw já ativo"
  elif ui_yesno "$(t ufw_title)" "$(t ufw_enable_q)"; then
    sys ufw --force enable || true
  fi
  ui_msgbox "$(t ufw_title)" "$(t ufw_done "$SSH_PORT")"$'\n\n'"$(t ufw_other_rules)"
  return 0
}

extra_fail2ban() {
  ui_msgbox "$(t f2b_title)" "$(t f2b_what "$SSH_PORT")"
  if ! ui_yesno "$(t confirm_t)" "$(t confirm_apply)"; then ui_msgbox "$(t confirm_t)" "$(t cancelled)"; return 1; fi
  if ! $DRY_RUN; then
    if ! have fail2ban-client; then
      sys_sh "DEBIAN_FRONTEND=noninteractive apt-get update -qq && DEBIAN_FRONTEND=noninteractive apt-get install -y -qq fail2ban" || true
    fi
    sys mkdir -p /etc/fail2ban/jail.d || true
    if ! put_file "/etc/fail2ban/jail.d/sshd.local" "[sshd]
enabled = true
port = $SSH_PORT
maxretry = 5
bantime = 1h
findtime = 10m
"; then
      ui_msgbox "$(t f2b_title)" "$(t f2b_fail)"
      return 1
    fi
    sys systemctl enable --now fail2ban || true
    sys systemctl restart fail2ban || true
    if have fail2ban-client && systemctl is-active fail2ban >/dev/null 2>&1; then
      ui_msgbox "$(t f2b_title)" "$(t f2b_done "$SSH_PORT")"
      return 0
    fi
    ui_msgbox "$(t f2b_title)" "$(t f2b_fail)"
    return 1
  fi
  log "DRY-RUN: fail2ban configurado para a porta $SSH_PORT"
  ui_msgbox "$(t f2b_title)" "$(t f2b_done "$SSH_PORT")"
  return 0
}

extra_updates() {
  ui_msgbox "$(t up_title)" "$(t up_what)"
  if ! ui_yesno "$(t confirm_t)" "$(t confirm_apply)"; then ui_msgbox "$(t confirm_t)" "$(t cancelled)"; return 1; fi
  if ! $DRY_RUN; then
    if ! dpkg -s unattended-upgrades >/dev/null 2>&1; then
      sys_sh "DEBIAN_FRONTEND=noninteractive apt-get update -qq && DEBIAN_FRONTEND=noninteractive apt-get install -y -qq unattended-upgrades" || true
    fi
    if ! put_file "/etc/apt/apt.conf.d/20auto-upgrades" 'APT::Periodic::Update-Package-Lists "1";
APT::Periodic::Unattended-Upgrade "1";
'; then
      ui_msgbox "$(t up_title)" "$(t up_fail)"
      return 1
    fi
    sys systemctl enable --now unattended-upgrades || true
    if dpkg -s unattended-upgrades >/dev/null 2>&1; then
      ui_msgbox "$(t up_title)" "$(t up_done)"
      return 0
    fi
    ui_msgbox "$(t up_title)" "$(t up_fail)"
    return 1
  fi
  log "DRY-RUN: unattended-upgrades ativado"
  ui_msgbox "$(t up_title)" "$(t up_done)"
  return 0
}

extra_tuning() {
  ui_msgbox "$(t tune_title)" "$(t tune_what)"
  if ! ui_yesno "$(t confirm_t)" "$(t confirm_apply)"; then ui_msgbox "$(t confirm_t)" "$(t cancelled)"; return 1; fi
  ensure_backup || return 1
  if ! dropin_set "MaxAuthTries" "3" \
    || ! dropin_set "LoginGraceTime" "30" \
    || ! dropin_set "X11Forwarding" "no" \
    || ! dropin_set "ClientAliveInterval" "300" \
    || ! dropin_set "ClientAliveCountMax" "2"; then
    ui_msgbox "$(t tune_title)" "$(t s_write_err "$LOGFILE")"
    return 1
  fi
  if ! commit_ssh "$(t tune_title)"; then return 1; fi
  ui_msgbox "$(t tune_title)" "$(t tune_done)"
  return 0
}

extra_allow_users() {
  local users bad=""
  ui_msgbox "$(t allow_title)" "$(t allow_what "$ADMIN_USER")"
  users="$(ui_input "$(t allow_title)" "$(t allow_what "$ADMIN_USER" | head -n 1)" "$ADMIN_USER")" || return 1
  [ -n "$users" ] || { ui_msgbox "$(t allow_title)" "$(t cancelled)"; return 1; }
  for u in $users; do
    if ! $DRY_RUN && ! id "$u" >/dev/null 2>&1; then bad="$bad $u"; fi
  done
  if [ -n "$bad" ]; then ui_msgbox "$(t allow_title)" "$(t allow_bad "$bad")"; return 1; fi
  if ! ui_yesno "$(t confirm_t)" "$(t confirm_apply)"; then ui_msgbox "$(t confirm_t)" "$(t cancelled)"; return 1; fi
  ensure_backup || return 1
  if ! dropin_set "AllowUsers" "$users"; then ui_msgbox "$(t allow_title)" "$(t s_write_err "$LOGFILE")"; return 1; fi
  if ! commit_ssh "$(t allow_title)"; then return 1; fi
  ui_msgbox "$(t allow_title)" "$(t allow_done "$users")"
  return 0
}

extras_menu() {
  while true; do
    local c
    c="$(ui_menu "$(t e_title)" "$(t e_text)" \
      "ufw|$(t e_ufw)|$(t e_ufw_d)" \
      "f2b|$(t e_fail2ban)|$(t e_fail2ban_d)" \
      "upd|$(t e_updates)|$(t e_updates_d)" \
      "tune|$(t e_tuning)|$(t e_tuning_d)" \
      "allow|$(t e_allow)|$(t e_allow_d)" \
      "back|$(t e_back)|")" || return 0
    case "$c" in
      ufw) extra_ufw;;
      f2b) extra_fail2ban;;
      upd) extra_updates;;
      tune) extra_tuning;;
      allow) extra_allow_users;;
      *) return 0;;
    esac
  done
}

# -----------------------------------------------------------------------------
# Desfazer
# -----------------------------------------------------------------------------
undo_all() {
  local latest bk
  ui_msgbox "$(t undo_title)" "$(t undo_what)"
  latest="$BACKUP_DIR/latest"
  if [ ! -f "$latest" ]; then ui_msgbox "$(t undo_title)" "$(t undo_none "$BACKUP_DIR")"; return 1; fi
  bk="$BACKUP_DIR/$(cat "$latest")"
  if [ ! -d "$bk" ]; then ui_msgbox "$(t undo_title)" "$(t undo_none "$BACKUP_DIR")"; return 1; fi
  if ! ui_yesno "$(t confirm_t)" "$(t confirm_apply)"; then ui_msgbox "$(t confirm_t)" "$(t cancelled)"; return 1; fi

  # guarda o estado atual, para não perder edições feitas depois do backup
  local pre
  pre="$BACKUP_DIR/pre-undo-$(date '+%Y%m%d-%H%M%S')"
  if ! snapshot "$pre"; then ui_msgbox "$(t undo_title)" "$(t s_backup_err)"; return 1; fi
  if ! restore_snapshot "$bk"; then ui_msgbox "$(t undo_title)" "$(t s_rollback_fail "$bk" "$LOGFILE")"; return 1; fi

  local out rc=0
  out="$(sshd_test)" || rc=$?
  if [ "$rc" -ne 0 ]; then
    # a configuração original também não passa: volta ao estado anterior
    restore_snapshot "$pre" || true
    reload_ssh || true
    ui_msgbox "$(t undo_title)" "$(t undo_fail "$out" "$LOGFILE")"$'\n\n'"$(t undo_prev "$pre")"
    return 1
  fi
  if ! reload_ssh; then
    ui_msgbox "$(t s_restart_fail_t)" "$(t s_restart_fail_text "$LOGFILE" "$pre")"
    return 1
  fi
  log "undo concluído com $bk"
  ui_msgbox "$(t undo_title)" "$(t undo_done "$bk")"$'\n\n'"$(t undo_prev "$pre")"
  return 0
}

# -----------------------------------------------------------------------------
# Estado
# -----------------------------------------------------------------------------
REPORT=""
N_OK=0; N_BAD=0; N_WARN=0; N_TOTAL=0
STATUS_NOROOT=0

st_ok()   { REPORT+="${MARK_OK} $1"$'\n'; N_OK=$((N_OK + 1)); }
st_bad()  { REPORT+="${MARK_NO} $1"$'\n'; N_BAD=$((N_BAD + 1)); }
st_warn() { REPORT+="${MARK_WARN} $1"$'\n'; N_WARN=$((N_WARN + 1)); }

status_build() {
  REPORT=""; N_OK=0; N_BAD=0; N_WARN=0
  local v noroot=0 uid f
  uid="$(id -u)"
  # Sem root há ficheiros que podem estar fechados (drop-ins 0600) e o
  # 'sshd -t' precisa das host keys: não inventar falhas que não existem.
  if [ "$uid" -ne 0 ]; then
    [ -r "$SSHD_CONFIG" ] || noroot=1
    for f in "$DROPIN_DIR"/*.conf; do
      [ -f "$f" ] || continue
      [ -r "$f" ] || noroot=1
    done
  fi
  STATUS_NOROOT=$noroot

  if [ "$noroot" = 1 ]; then st_warn "$(t st_noroot "$(basename "$DROPIN")")"
  elif [ -f "$DROPIN" ]; then st_ok "$(t st_dropin)"
  else st_bad "$(t st_dropin)"; fi

  if [ "$noroot" = 1 ]; then st_warn "$(t st_noroot Port)"; else
    v="$(effective Port)"
    if [ "$v" = "$SSH_PORT" ]; then st_ok "$(t st_port "$v")"
    else st_bad "$(t st_port_bad "${v:-22}" "$SSH_PORT")"; fi
  fi

  if [ "$noroot" = 1 ]; then st_warn "$(t st_noroot PermitRootLogin)"; else
    v="$(effective PermitRootLogin)"
    case "$v" in no|prohibit-password|without-password) st_ok "$(t st_root)";; *) st_bad "$(t st_root_bad "${v:-yes}")";; esac
  fi

  if [ "$noroot" = 1 ]; then st_warn "$(t st_noroot PasswordAuthentication)"; else
    v="$(effective PasswordAuthentication)"
    if [ "$v" = "no" ]; then st_ok "$(t st_pass)"; else st_bad "$(t st_pass_bad "${v:-yes}")"; fi
  fi

  if [ "$noroot" = 1 ]; then st_warn "$(t st_noroot KbdInteractiveAuthentication)"; else
    v="$(effective KbdInteractiveAuthentication)"
    if [ "$v" = "no" ]; then st_ok "$(t st_kbd)"; else st_warn "$(t st_kbd_bad "${v:-?}")"; fi
  fi

  if [ "$noroot" = 1 ]; then st_warn "$(t st_noroot PubkeyAuthentication)"; else
    v="$(effective PubkeyAuthentication)"
    if [ "$v" = "no" ]; then st_bad "$(t st_pubkey_bad)"; else st_ok "$(t st_pubkey)"; fi
  fi

  if [ "$uid" -ne 0 ]; then st_warn "$(t st_syntax_noroot)"; else
    local out rc=0
    out="$(sshd_test)" || rc=$?
    if [ "$rc" -eq 0 ]; then st_ok "$(t st_syntax)"; else st_bad "$(t st_syntax_bad)"; fi
  fi

  if ufw_active; then
    if ufw_has_rule "$SSH_PORT"; then st_ok "$(t st_ufw "$SSH_PORT")"; else st_warn "$(t st_ufw_partial "$SSH_PORT")"; fi
  else
    st_warn "$(t st_ufw_off)"
  fi

  if $DRY_RUN; then
    st_warn "$(t st_f2b_bad)"
    st_warn "$(t st_up_bad)"
    st_ok "$(t st_socket_off)"
  else
    if have fail2ban-client && systemctl is-active fail2ban >/dev/null 2>&1; then st_ok "$(t st_f2b)"; else st_warn "$(t st_f2b_bad)"; fi
    if dpkg -s unattended-upgrades >/dev/null 2>&1; then st_ok "$(t st_up)"; else st_warn "$(t st_up_bad)"; fi
    if is_socket_activated; then
      if [ -f "$SOCKET_CONF" ]; then st_ok "$(t st_socket "$SSH_PORT")"; else st_bad "$(t st_socket_bad)"; fi
    fi
  fi

  if user_has_key "$ADMIN_USER"; then st_ok "$(t st_key "$ADMIN_USER")"; else st_warn "$(t st_key_bad "$ADMIN_USER")"; fi

  N_TOTAL=$((N_OK + N_BAD + N_WARN))
}

status_mode() { # devolve 0 se não houver falhas
  MARK_OK="✅"; MARK_NO="❌"; MARK_WARN="⚠️"
  # sem subshell: os contadores têm de chegar ao [ "$N_BAD" -eq 0 ] do fim
  status_build
  local out
  out="$REPORT"$'\n'"$(t st_summary "$N_TOTAL" "$N_OK" "$N_BAD" "$N_WARN")"$'\n\n'
  if [ "${STATUS_NOROOT:-0}" = "1" ]; then
    # nada foi validado: dar a conclusão como boa seria enganador
    out+="$(t st_noroot_hint)"$'\n'
  else
    out+="$(if [ "$N_BAD" -eq 0 ]; then t st_all_ok; else t st_fix; fi)"$'\n'
  fi
  if [ "$UI" = "text" ]; then
    printf '\n\033[1m== %s ==\033[0m\n%s' "$(t st_title)" "$out"
    printf '%s\n' "$(t log_note "$LOGFILE")"
  else
    ui_textbox "$(t st_title)" "$out"
  fi
  [ "$N_BAD" -eq 0 ]
}

# -----------------------------------------------------------------------------
# Monitor — dashboard de só leitura (CPU, memória, disco, rede, processos)
#   sshield.sh --monitor      (não precisa de root, não altera nada)
# -----------------------------------------------------------------------------
_msg mon_hist "histórico" "history"
_msg mon_cores "núcleos" "cores"
_msg mon_procs "PROCESSOS · por CPU" "PROCESSES · by CPU"
_msg mon_idle "sem operações do SSHield a correr" "no SSHield work running"
_msg mon_hint "q sair    + / - intervalo (%ss)    r limpar histórico" \
  "q quit    + / - refresh (%ss)    r reset history"
_msg mon_act_label "ATIVO" "ACTIVE"
_msg mon_missing "O monitor precisa de /proc. Corre num Linux com um terminal." \
  "The monitor needs /proc. Run it on Linux, in a terminal."
_msg menu_monitor "Monitor: ./sshield.sh --monitor (noutro terminal)" \
  "Monitor: ./sshield.sh --monitor (other terminal)"

MON_INTERVAL="${MON_INTERVAL:-2}"
MON_PROC_ROOT="${MON_PROC_ROOT:-/proc}"
MON_HIST_MAX=40
MON_UTF=0
MON_PAGE_KB=4
MON_NCORES=1
MON_MTOTAL=0; MON_MAVAIL=0; MON_STOTAL=0; MON_SFREE=0
MON_DTOTAL=0; MON_DUSED=0
MON_UP=0; MON_L1=0.00; MON_L2=0.00; MON_L3=0.00
MON_PT=0; MON_PI=0; MON_CPU=0; MON_DTOT=0
MON_RX=0; MON_TX=0; MON_PRX=0; MON_PTX=0; MON_NIF="-"
MON_RX_RATE=0; MON_TX_RATE=0
MON_DR=0; MON_DW=0; MON_PDR=0; MON_PDW=0
MON_DR_RATE=0; MON_DW_RATE=0
MON_LAST_MS=0; MON_ELAPSED=0; MON_FIRST=1
MON_COUNT=0; MON_FRAME=""; MON_BAR=""; MON_SPARK=""; MON_RULE=""; MON_CUT=""
MON_BAR=""; MON_SPARK=""
MON_TOP=()
MON_ROWS=()
declare -a MON_HIST=() MON_CORE_PCT=() MON_CORE_T=() MON_CORE_I=()
declare -A MON_UPREV=() MON_UNAME=() MON_COMM=() MON_PCPU=() MON_CHILD=()
declare -a MON_SSHIELD=()

MON_C0=$'\033[0m'
MON_CB=$'\033[1m'
MON_CDIM=$'\033[38;5;244m'
MON_CCY=$'\033[38;5;81m'
MON_CG=$'\033[38;5;114m'
MON_CY=$'\033[38;5;221m'
MON_CR=$'\033[38;5;203m'
MON_CE=$'\033[38;5;238m'

mon_utf8() {
  [ "${MON_ASCII:-0}" = "1" ] && return 1
  case "${LC_ALL:-}${LC_CTYPE:-}${LANG:-}" in
    *UTF-8*|*utf-8*|*UTF8*|*utf8*) return 0;;
  esac
  return 1
}

mon_now_ms() {
  if [ -n "${EPOCHREALTIME:-}" ]; then
    local t="${EPOCHREALTIME/,/.}" f
    f="${t#*.}"; f="${f}000"
    MON_NOW_MS=$(( ${t%.*} * 1000 + 10#${f:0:3} ))
  else
    MON_NOW_MS=$(( $(date +%s) * 1000 ))
  fi
}

mon_init() {
  mon_utf8 && MON_UTF=1
  local ps nc
  ps="$(getconf PAGESIZE 2>/dev/null || printf 4096)"
  case "$ps" in ''|*[!0-9]*) ps=4096;; esac
  MON_PAGE_KB=$(( (ps + 1023) / 1024 ))
  nc="$(getconf _NPROCESSORS_ONLN 2>/dev/null || printf 1)"
  case "$nc" in ''|*[!0-9]*) nc=1;; esac
  MON_NCORES=$nc
  case "$MON_INTERVAL" in ''|*[!0-9]*) MON_INTERVAL=2;; esac
  [ "$MON_INTERVAL" -ge 1 ] || MON_INTERVAL=1
  [ "$MON_INTERVAL" -le 30 ] || MON_INTERVAL=30
  local u _x uid _r
  if [ -r /etc/passwd ]; then
    while IFS=: read -r u _x uid _r; do
      [ -n "$u" ] && MON_UNAME["$uid"]="$u"
    done < /etc/passwd
  fi
}

mon_color() { # pct -> cor
  if [ "$1" -ge 85 ]; then printf '%s' "$MON_CR"
  elif [ "$1" -ge 60 ]; then printf '%s' "$MON_CY"
  else printf '%s' "$MON_CG"; fi
}

mon_bar() { # pct width -> MON_BAR
  local p="$1" w="$2" f i full empty col
  [ "$p" -lt 0 ] && p=0
  [ "$p" -gt 100 ] && p=100
  f=$(( p * w / 100 ))
  full="█"; empty="░"
  if [ "$MON_UTF" != "1" ]; then full="#"; empty="-"; fi
  col="$(mon_color "$p")"
  MON_BAR="$col"
  for ((i = 0; i < f; i++)); do MON_BAR+="$full"; done
  MON_BAR+="$MON_CE"
  for ((i = f; i < w; i++)); do MON_BAR+="$empty"; done
  MON_BAR+="$MON_C0"
}

mon_spark() { # width -> MON_SPARK (histórico de CPU)
  local w="$1" n i idx out=""
  local -a g=(▁ ▂ ▃ ▄ ▅ ▆ ▇ █)
  [ "$MON_UTF" = "1" ] || g=(. : - = + '*' '#' '%')
  n=${#MON_HIST[@]}
  [ "$n" -gt "$w" ] && n="$w"
  MON_SPARK="$MON_CCY"
  local start=$(( ${#MON_HIST[@]} - n ))
  [ "$start" -lt 0 ] && start=0
  for ((i = start; i < start + n; i++)); do
    idx=$(( MON_HIST[i] * 7 / 100 ))
    [ "$idx" -gt 7 ] && idx=7
    out+="${g[$idx]}"
  done
  [ -n "$out" ] || out="-"
  MON_SPARK="${MON_SPARK}${out}${MON_C0}"
}

mon_rule() { # titulo largura -> MON_RULE
  local t="$1" w="$2" i ch fill=""
  local n=$(( w - 5 - ${#t} ))
  [ "$n" -lt 4 ] && n=4
  ch="─"; [ "$MON_UTF" = "1" ] || ch="-"
  for ((i = 0; i < n; i++)); do fill+="$ch"; done
  MON_RULE="  ${MON_CCY}${t}${MON_C0} ${MON_CE}${fill}${MON_C0}"
}

mon_cut() { # texto limite -> MON_CUT
  local s="$1" n="$2"
  if [ "${#s}" -gt "$n" ] && [ "$n" -ge 2 ]; then
    s="${s:0:n-1}"
    if [ "$MON_UTF" = "1" ]; then s="${s}…"; else s="${s}~"; fi
  fi
  MON_CUT="$s"
}

mon_h() { # kB -> 1.2G
  local kb="$1"
  [ "$kb" -lt 0 ] && kb=0
  if [ "$kb" -ge 1048576 ]; then
    printf '%d.%dG' $(( kb / 1048576 )) $(( (kb % 1048576) * 10 / 1048576 ))
  elif [ "$kb" -ge 1024 ]; then
    printf '%d.%dM' $(( kb / 1024 )) $(( (kb % 1024) * 10 / 1024 ))
  else
    printf '%dK' "$kb"
  fi
}

mon_rate() { # kB/s -> texto legível
  local k="$1"
  [ "$k" -lt 0 ] && k=0
  if [ "$k" -ge 1048576 ]; then
    printf '%d.%dG/s' $(( k / 1048576 )) $(( (k % 1048576) * 10 / 1048576 ))
  elif [ "$k" -ge 1024 ]; then
    printf '%d.%dM/s' $(( k / 1024 )) $(( (k % 1024) * 10 / 1024 ))
  else
    printf '%dK/s' "$k"
  fi
}

mon_uptime_h() {
  local s="$1"
  if [ "$s" -ge 86400 ]; then printf '%dd %02dh' $(( s / 86400 )) $(( (s % 86400) / 3600 ))
  elif [ "$s" -ge 3600 ]; then printf '%dh %02dm' $(( s / 3600 )) $(( (s % 3600) / 60 ))
  else printf '%dm' $(( s / 60 )); fi
}

mon_cpu() {
  local f="$MON_PROC_ROOT/stat" line v tot=0 idle dt di pct
  [ -r "$f" ] || return 0
  read -r line < "$f"
  set -- $line
  shift
  for v in "$@"; do case "$v" in ''|*[!0-9]*) continue;; esac; tot=$(( tot + v )); done
  idle=$(( ${4:-0} + ${5:-0} ))
  dt=$(( tot - MON_PT ))
  di=$(( idle - MON_PI ))
  if [ "$MON_PT" -eq 0 ] || [ "$dt" -le 0 ]; then MON_CPU=0; MON_DTOT=0
  else MON_CPU=$(( (dt - di) * 100 / dt )); MON_DTOT=$dt; fi
  [ "$MON_CPU" -lt 0 ] && MON_CPU=0
  [ "$MON_CPU" -gt 100 ] && MON_CPU=100
  MON_PT=$tot; MON_PI=$idle
  MON_HIST+=("$MON_CPU")
  local n=${#MON_HIST[@]}
  [ "$n" -gt "$MON_HIST_MAX" ] && MON_HIST=("${MON_HIST[@]:$(( n - MON_HIST_MAX ))}")

  # por núcleo
  MON_CORE_PCT=()
  local content
  content="$(< "$f")"
  local idx=0
  while IFS= read -r line; do
    case "$line" in cpu[0-9]*) ;; *) continue;; esac
    set -- $line; shift
    tot=0
    for v in "$@"; do case "$v" in ''|*[!0-9]*) continue;; esac; tot=$(( tot + v )); done
    idle=$(( ${4:-0} + ${5:-0} ))
    dt=$(( tot - ${MON_CORE_T[$idx]:-0} ))
    di=$(( idle - ${MON_CORE_I[$idx]:-0} ))
    if [ "${MON_CORE_T[$idx]:-0}" -eq 0 ] || [ "$dt" -le 0 ]; then pct=0
    else pct=$(( (dt - di) * 100 / dt )); fi
    [ "$pct" -lt 0 ] && pct=0
    [ "$pct" -gt 100 ] && pct=100
    MON_CORE_PCT+=("$pct")
    MON_CORE_T[$idx]=$tot; MON_CORE_I[$idx]=$idle
    idx=$(( idx + 1 ))
  done <<< "$content"
}

mon_mem() {
  local f="$MON_PROC_ROOT/meminfo" k v
  [ -r "$f" ] || return 0
  while read -r k v _; do
    case "$k" in
      MemTotal:) MON_MTOTAL=$v;;
      MemAvailable:) MON_MAVAIL=$v;;
      SwapTotal:) MON_STOTAL=$v;;
      SwapFree:) MON_SFREE=$v;;
    esac
  done < "$f"
}

mon_disk() {
  local fs total used avail cap mnt
  if df -P / >/dev/null 2>&1; then
    while read -r fs total used avail cap mnt; do
      [ "$fs" = "Filesystem" ] && continue
      MON_DTOTAL=$total; MON_DUSED=$used
    done <<< "$(df -P / 2>/dev/null)"
  fi
  local f="$MON_PROC_ROOT/diskstats" name sr sw dr=0 dw=0
  if [ -r "$f" ]; then
    while read -r _a _b name _c _d sr _e _f _g sw _rest; do
      case "$name" in sd*|vd*|nvme*|hd*|xvd*) ;; *) continue;; esac
      case "$sr" in ''|*[!0-9]*) continue;; esac
      case "$sw" in ''|*[!0-9]*) continue;; esac
      dr=$(( dr + sr )); dw=$(( dw + sw ))
    done < "$f"
  fi
  MON_DR=$(( dr / 2 )); MON_DW=$(( dw / 2 ))   # setores de 512 B -> kB
}

mon_net() {
  local f="$MON_PROC_ROOT/net/dev" line name rest r t
  local best="" bestrx=0 rx=0 tx=0
  [ -r "$f" ] || return 0
  while IFS= read -r line; do
    case "$line" in *:*) ;; *) continue;; esac
    name="${line%%:*}"
    name="${name// /}"
    [ "$name" = "lo" ] && continue
    [ -z "$name" ] && continue
    rest="${line#*:}"
    set -- $rest
    r="${1:-0}"; t="${9:-0}"
    case "$r" in ''|*[!0-9]*) continue;; esac
    rx=$(( rx + r )); tx=$(( tx + t ))
    if [ "$r" -gt "$bestrx" ]; then bestrx=$r; best=$name; fi
  done < "$f"
  MON_RX=$rx; MON_TX=$tx
  [ -n "$best" ] && MON_NIF="$best"
}

mon_procs() {
  local d pid statline comm rest st ppid ut stt rss j delta cpu mem user
  local dtot=$MON_DTOT nc=$MON_NCORES total=0
  MON_ROWS=(); MON_SSHIELD=(); MON_COMM=(); MON_PCPU=(); MON_CHILD=()
  local -A newp=()
  for d in "$MON_PROC_ROOT"/[0-9]*; do
    [ -d "$d" ] || continue
    [ -r "$d/stat" ] || continue
    pid="${d##*/}"
    [ "$pid" = "$$" ] && continue
    statline="$(< "$d/stat")"
    comm="${statline#*(}"
    comm="${comm%%)*}"
    rest="${statline##*) }"
    set -- $rest
    st="${1:-}"; ppid="${2:-0}"
    ut="${12:-0}"; stt="${13:-0}"; rss="${22:-0}"
    [ "$st" = "Z" ] && continue
    total=$(( total + 1 ))
    MON_CHILD[$ppid]="${MON_CHILD[$ppid]:-}$pid "
    j=$(( ut + stt ))
    delta=$(( j - ${MON_UPREV[$pid]:-0} ))
    [ "$delta" -lt 0 ] && delta=0
    newp[$pid]=$j
    if [ "$dtot" -gt 0 ]; then cpu=$(( delta * 100 * nc / dtot )); else cpu=0; fi
    [ "$cpu" -gt 999 ] && cpu=999
    if [ "$MON_MTOTAL" -gt 0 ]; then mem=$(( rss * MON_PAGE_KB * 100 / MON_MTOTAL )); else mem=0; fi
    [ "$mem" -gt 100 ] && mem=100
    user="?"
    if [ -r "$d/status" ]; then
      local k v
      while read -r k v _r; do
        if [ "$k" = "Uid:" ]; then user="${MON_UNAME[$v]:-$v}"; break; fi
      done < "$d/status"
    fi
    MON_COMM[$pid]="$comm"
    MON_PCPU[$pid]=$cpu
    case "$comm" in *sshield*) [ "$pid" != "$$" ] && MON_SSHIELD+=("$pid");; esac
    MON_ROWS+=("$cpu|$pid|$user|$mem|$comm")
  done
  MON_UPREV=()
  for pid in "${!newp[@]}"; do MON_UPREV[$pid]="${newp[$pid]}"; done
  MON_COUNT=$total
}

mon_activity() { # -> MON_ACT
  local pid c out=""
  if [ "${#MON_SSHIELD[@]}" -gt 0 ]; then
    for pid in ${MON_SSHIELD[@]+"${MON_SSHIELD[@]}"}; do
      out+="pid $pid ${MON_COMM[$pid]:-?}"
      for c in ${MON_CHILD[$pid]:-}; do
        out+=" → ${MON_COMM[$c]:-?}($c) ${MON_PCPU[$c]:-0}%"
      done
      out+="   "
    done
  fi
  [ -n "$out" ] || out="${MON_CDIM}$(t mon_idle)${MON_C0}"
  MON_ACT="$out"
}

mon_sysinfo() {
  local up _a l1 l2 l3 _b
  if [ -r "$MON_PROC_ROOT/uptime" ]; then
    read -r up _a < "$MON_PROC_ROOT/uptime"
    MON_UP="${up%%.*}"
  fi
  if [ -r "$MON_PROC_ROOT/loadavg" ]; then
    read -r l1 l2 l3 _b < "$MON_PROC_ROOT/loadavg"
    MON_L1="${l1:-0}"; MON_L2="${l2:-0}"; MON_L3="${l3:-0}"
  fi
}

mon_sample() {
  local prev=$MON_LAST_MS rx tx dr dw
  mon_now_ms
  MON_ELAPSED=$(( MON_NOW_MS - prev ))
  [ "$MON_ELAPSED" -gt 0 ] || MON_ELAPSED=1000
  MON_LAST_MS=$MON_NOW_MS

  mon_sysinfo
  mon_cpu
  mon_mem
  mon_disk
  mon_net
  mon_procs
  mon_activity

  if [ "$MON_FIRST" = "1" ]; then
    MON_RX_RATE=0; MON_TX_RATE=0; MON_DR_RATE=0; MON_DW_RATE=0
    MON_FIRST=0
  else
    rx=$(( (MON_RX - MON_PRX) * 1000 / MON_ELAPSED )); [ "$rx" -lt 0 ] && rx=0
    tx=$(( (MON_TX - MON_PTX) * 1000 / MON_ELAPSED )); [ "$tx" -lt 0 ] && tx=0
    dr=$(( (MON_DR - MON_PDR) * 1000 / MON_ELAPSED )); [ "$dr" -lt 0 ] && dr=0
    dw=$(( (MON_DW - MON_PDW) * 1000 / MON_ELAPSED )); [ "$dw" -lt 0 ] && dw=0
    MON_RX_RATE=$rx; MON_TX_RATE=$tx; MON_DR_RATE=$dr; MON_DW_RATE=$dw
  fi
  MON_PRX=$MON_RX; MON_PTX=$MON_TX; MON_PDR=$MON_DR; MON_PDW=$MON_DW
}

mon_frame() { # largura altura -> MON_FRAME
  local w="$1" h="$2"
  local -a L=()
  local barw=$(( w / 3 ))
  [ "$barw" -lt 12 ] && barw=12
  [ "$barw" -gt 34 ] && barw=34
  local host="${HOSTNAME:-$(uname -n 2>/dev/null)}"
  local now mempct=0 swappct=0 diskpct=0 line i
  now="$(date '+%H:%M:%S')"
  [ "$MON_MTOTAL" -gt 0 ] && mempct=$(( (MON_MTOTAL - MON_MAVAIL) * 100 / MON_MTOTAL ))
  [ "$MON_STOTAL" -gt 0 ] && swappct=$(( (MON_STOTAL - MON_SFREE) * 100 / MON_STOTAL ))
  [ "$MON_DTOTAL" -gt 0 ] && diskpct=$(( MON_DUSED * 100 / MON_DTOTAL ))

  L+=("  ${MON_CB}SSHield monitor${MON_C0}  ${MON_CDIM}${host}${MON_C0} · ${now} · up $(mon_uptime_h "${MON_UP:-0}") · load ${MON_L1} ${MON_L2} ${MON_L3}")
  mon_rule "" "$w"; L+=("$MON_RULE")

  mon_bar "$MON_CPU" "$barw"
  L+=("  ${MON_CCY}CPU${MON_C0}  ${MON_BAR} ${MON_CB}$(printf '%3s' "$MON_CPU")%${MON_C0}   ${MON_NCORES} ${MON_CDIM}threads${MON_C0}")

  if [ "$w" -ge 72 ]; then
    mon_spark "$(( w - 22 ))"
    L+=("       ${MON_CDIM}$(t mon_hist)${MON_C0} ${MON_SPARK}")
    line="       ${MON_CDIM}$(t mon_cores)${MON_C0} "
    local n=0
    for i in ${MON_CORE_PCT[@]+"${MON_CORE_PCT[@]}"}; do
      line+="$((n + 1)):$(mon_color "$i")${i}%${MON_C0}  "
      n=$(( n + 1 ))
      [ "$n" -ge 8 ] && break
    done
    L+=("$line")
  fi

  mon_bar "$mempct" "$barw"
  L+=("  ${MON_CCY}MEM${MON_C0}  ${MON_BAR} ${MON_CB}$(printf '%3s' "$mempct")%${MON_C0}   $(mon_h "$(( MON_MTOTAL - MON_MAVAIL ))") / $(mon_h "$MON_MTOTAL")   ${MON_CDIM}swap${MON_C0} $(mon_h "$(( MON_STOTAL - MON_SFREE ))")/$(mon_h "$MON_STOTAL") ${MON_CDIM}(${swappct}%)${MON_C0}")

  mon_bar "$diskpct" "$barw"
  L+=("  ${MON_CCY}DSK${MON_C0}  ${MON_BAR} ${MON_CB}$(printf '%3s' "$diskpct")%${MON_C0}   $(mon_h "$MON_DUSED") / $(mon_h "$MON_DTOTAL") ${MON_CDIM}/${MON_C0}   ${MON_CDIM}r${MON_C0} $(mon_rate "$MON_DR_RATE")  ${MON_CDIM}w${MON_C0} $(mon_rate "$MON_DW_RATE")")

  L+=("  ${MON_CCY}NET${MON_C0}  ${MON_CG}↓${MON_C0} $(mon_rate "$MON_RX_RATE")   ${MON_CR}↑${MON_C0} $(mon_rate "$MON_TX_RATE")   ${MON_CDIM}${MON_NIF}${MON_C0}")

  mon_rule "" "$w"; L+=("$MON_RULE")
  L+=("  ${MON_CB}$(t mon_procs)${MON_C0} ${MON_CDIM}· ${MON_COUNT} total${MON_C0}")
  L+=("  ${MON_CDIM}$(printf '%6s %-10s %5s %5s  %s' PID USER CPU% MEM% COMMAND)${MON_C0}")

  local maxrows=$(( h - 17 ))
  [ "$maxrows" -lt 3 ] && maxrows=3
  [ "$maxrows" -gt 10 ] && maxrows=10
  if [ "${#MON_ROWS[@]}" -gt 0 ]; then
    while IFS='|' read -r cpu pid user mem comm; do
      [ -n "${pid:-}" ] || continue
      mon_cut "$comm" "$(( w - 34 ))"
      local cu="$MON_C0"
      [ "$cpu" -ge 50 ] && cu="$MON_CY"
      [ "$cpu" -ge 85 ] && cu="$MON_CR"
      case "$comm" in *sshield*) cu="$MON_CCY";; esac
      L+=("  ${MON_CDIM}$(printf '%6s' "$pid")${MON_C0} $(printf '%-10s' "${user:0:10}") ${cu}$(printf '%5s' "$cpu")${MON_C0} $(printf '%5s' "$mem")  ${cu}${MON_CUT}${MON_C0}")
    done < <(printf '%s\n' ${MON_ROWS[@]+"${MON_ROWS[@]}"} | sort -t'|' -k1,1nr -k2,2n | head -n "$maxrows")
  else
    L+=("  ${MON_CDIM}—${MON_C0}")
  fi

  mon_rule "" "$w"; L+=("$MON_RULE")
  mon_cut "$MON_ACT" "$(( w - 12 ))"
  L+=("  ${MON_CCY}$(t mon_act_label)${MON_C0}  ${MON_CUT}")

  mon_rule "" "$w"; L+=("$MON_RULE")
  L+=("  ${MON_CDIM}$(t mon_hint "$MON_INTERVAL")${MON_C0}")

  MON_FRAME=""
  local count=0
  for line in "${L[@]}"; do
    [ "$count" -ge "$h" ] && break
    MON_FRAME+="${line}"$'\033[K\n'
    count=$(( count + 1 ))
  done
}

mon_once() {
  # Sem TTY: um frame em texto simples. Duas amostras para que a CPU e os
  # débitos não saiam sempre a zero (a primeira amostra não tem delta).
  MON_ASCII=1
  mon_init
  mon_sample
  if [ -d "$MON_PROC_ROOT" ]; then sleep 1; mon_sample; fi
  mon_frame 100 40
  printf '%s' "$MON_FRAME" | sed "s/$(printf '\033')\[[0-9;?]*[a-zA-Z]//g"
}

mon_enter() { printf '\033[?1049h\033[?25l\033[2J'; }
mon_leave() { printf '\033[?25h\033[?1049l'; }

mon_run() {
  if [ ! -d "$MON_PROC_ROOT" ]; then
    printf '%s\n' "$(t mon_missing)" >&2
    return 1
  fi
  if [ ! -t 0 ] || [ ! -t 1 ]; then mon_once; return 0; fi
  mon_init
  mon_enter
  trap 'mon_leave; exit 0' INT TERM
  local w h key
  while true; do
    w="$(tput cols 2>/dev/null || printf '%s' "${COLUMNS:-80}")"
    h="$(tput lines 2>/dev/null || printf '%s' "${LINES:-24}")"
    case "$w" in ''|*[!0-9]*) w=80;; esac
    case "$h" in ''|*[!0-9]*) h=24;; esac
    [ "$w" -lt 40 ] && w=40
    [ "$h" -lt 12 ] && h=12
    mon_sample
    mon_frame "$w" "$h"
    printf '\033[H%s\033[J' "$MON_FRAME"
    if read -rsn1 -t "$MON_INTERVAL" key; then
      case "$key" in
        q|Q) break;;
        +|=) [ "$MON_INTERVAL" -lt 30 ] && MON_INTERVAL=$(( MON_INTERVAL + 1 ));;
        -|_) [ "$MON_INTERVAL" -gt 1 ] && MON_INTERVAL=$(( MON_INTERVAL - 1 ));;
        r|R) MON_HIST=(); MON_FIRST=1;;
        *) ;;
      esac
    fi
  done
  mon_leave
  return 0
}

# -----------------------------------------------------------------------------
# Menu principal
# -----------------------------------------------------------------------------
main_menu() {
  ui_menu "$(t menu_title)" "$(t menu_text "$ADMIN_USER" "$DROPIN")"$'\n\n'"$(t menu_monitor)" \
    "status|$(t m_status)|$(t m_status_d)" \
    "all|$(t m_all)|$(t m_all_d)" \
    "backup|$(t m_backup)|$(t m_backup_d)" \
    "port|$(t m_port)|$(t m_port_d)" \
    "root|$(t m_root)|$(t m_root_d)" \
    "keys|$(t m_keys)|$(t m_keys_d)" \
    "validate|$(t m_validate)|$(t m_validate_d)" \
    "verify|$(t m_verify)|$(t m_verify_d)" \
    "close22|$(t m_close22)|$(t m_close22_d)" \
    "extras|$(t m_extras)|$(t m_extras_d)" \
    "undo|$(t m_undo)|$(t m_undo_d)" \
    "lang|$(t m_lang)|" \
    "exit|$(t m_exit)|$(t m_exit_d)"
}

main_loop() {
  local c
  while true; do
    c="$(main_menu)" || { printf '\n'; return 0; }
    case "$c" in
      status) status_mode || true;;
      all) apply_all || true;;
      backup) step_backup || true;;
      port) step_port || true;;
      root) step_root || true;;
      keys) step_keys || true;;
      validate) step_validate || true;;
      verify) step_verify || true;;
      close22) step_close22 || true;;
      extras) extras_menu;;
      undo) undo_all || true;;
      lang) if [ "$UI_LANG" = "pt" ]; then UI_LANG="en"; else UI_LANG="pt"; fi;;
      "" ) ;;
      *) return 0;;
    esac
  done
}

# -----------------------------------------------------------------------------
# Argumentos, preparação
# -----------------------------------------------------------------------------
usage() {
  cat <<EOF
$PROG $VERSION — $AUTHOR

  sudo ./sshield.sh              Menu interativo (PT; muda para EN com L)
  sudo ./sshield.sh --status     Relatório só de leitura, para cron/CI
  ./sshield.sh --monitor         Dashboard ao vivo (CPU, memória, disco, rede)
  ./sshield.sh --monitor --interval 1
       ./sshield.sh --dry-run    Simulação: não altera o sistema
       ./sshield.sh --lang en    Arranca em inglês
       ./sshield.sh --version    Versão
       ./sshield.sh --help       Esta ajuda
EOF
}

setup_simulation() {
  SIM_ROOT="$(mktemp -d 2>/dev/null || echo "/tmp/sshield-sim-$$")"
  mkdir -p "$SIM_ROOT/etc/ssh/sshd_config.d" "$SIM_ROOT/var/backups/sshield" \
           "$SIM_ROOT/var/log" "$SIM_ROOT/home/ubuntu/.ssh" "$SIM_ROOT/etc/systemd/system"
  cat > "$SIM_ROOT/etc/ssh/sshd_config" <<'EOS'
# Simulated /etc/ssh/sshd_config (Debian-like)
Include /etc/ssh/sshd_config.d/*.conf
Port 22
PermitRootLogin yes
PasswordAuthentication yes
KbdInteractiveAuthentication yes
PubkeyAuthentication yes
UsePAM yes
X11Forwarding yes
EOS
  cat > "$SIM_ROOT/etc/ssh/sshd_config.d/50-cloud-init.conf" <<'EOS'
# cloud-init sample
PasswordAuthentication yes
EOS
  printf 'ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAISIMULATEDKEYONLYFORDRYRUNSSHIELD demo@sim\n' \
    > "$SIM_ROOT/home/ubuntu/.ssh/authorized_keys"
  chmod 700 "$SIM_ROOT/home/ubuntu/.ssh" 2>/dev/null || true
  chmod 600 "$SIM_ROOT/home/ubuntu/.ssh/authorized_keys" 2>/dev/null || true

  SSHD_CONFIG="$SIM_ROOT/etc/ssh/sshd_config"
  DROPIN_DIR="$SIM_ROOT/etc/ssh/sshd_config.d"
  DROPIN="$DROPIN_DIR/99-hardening.conf"
  BACKUP_DIR="$SIM_ROOT/var/backups/sshield"
  SOCKET_DIR="$SIM_ROOT/etc/systemd/system/ssh.socket.d"
  SOCKET_CONF="$SOCKET_DIR/99-sshield.conf"
  LOGFILE="$SIM_ROOT/var/log/sshield.log"
}

cleanup_sim() {
  [ -n "$SIM_ROOT" ] && [ -d "$SIM_ROOT" ] && rm -rf "$SIM_ROOT"
}

log_init() {
  if $DRY_RUN; then LOGFILE="$SIM_ROOT/var/log/sshield.log"; else LOGFILE="/var/log/sshield.log"; fi
  # 2>/dev/null primeiro: se o redirecionamento falhar, o aviso também é calado
  if ! : 2>/dev/null >> "$LOGFILE"; then
    LOGFILE="${TMPDIR:-/tmp}/sshield.log"
    : 2>/dev/null >> "$LOGFILE" || LOGFILE="/dev/null"
  fi
}

parse_args() {
  while [ "$#" -gt 0 ]; do
    case "$1" in
      --dry-run) DRY_RUN=true;;
      --status) STATUS_ONLY=true;;
      --monitor) MONITOR_ONLY=true;;
      --interval) shift; MON_INTERVAL="${1:-2}";;
      --lang) shift; UI_LANG="${1:-pt}";;
      --lang=*) UI_LANG="${1#*=}";;
      --pt|--portugues) UI_LANG="pt";;
      --en|--english) UI_LANG="en";;
      -v|--verbose) VERBOSE=1;;
      --version) printf '%s %s\n' "$PROG" "$VERSION"; exit 0;;
      -h|--help) usage; exit 0;;
      *) printf 'Opção desconhecida / unknown option: %s\n' "$1" >&2; usage >&2; exit 2;;
    esac
    shift
  done
  case "$UI_LANG" in pt|en) ;; *) UI_LANG="pt";; esac
}

main() {
  parse_args "$@"
  if $MONITOR_ONLY; then
    mon_run
    exit $?
  fi
  $DRY_RUN && setup_simulation
  log_init
  detect_distro
  ADMIN_USER="$(detect_admin_user)"
  log "início: $PROG $VERSION (lang=$UI_LANG dry=$DRY_RUN user=$ADMIN_USER)"

  if $STATUS_ONLY; then
    UI="text"
    if ! $DRY_RUN && ! sshd_present; then
      printf '%s\n' "$(t no_sshd_text)"
      exit 2
    fi
    status_mode
    local rc=$?
    $DRY_RUN && cleanup_sim
    exit "$rc"
  fi

  if ! $DRY_RUN; then
    if [ "$(id -u)" -ne 0 ]; then
      choose_ui
      ui_msgbox "$(t need_root_t)" "$(t need_root_text)"
      exit 1
    fi
    if ! sshd_present; then
      choose_ui
      ui_msgbox "$(t no_sshd_t)" "$(t no_sshd_text)"
      exit 1
    fi
    if [ "$SUPPORTED" -ne 1 ]; then
      choose_ui
      ui_msgbox "$(t unsupported_t)" "$(t unsupported_text "$DISTRO_NAME")"
      exit 1
    fi
  fi

  choose_ui
  if $DRY_RUN; then
    ui_msgbox "$(t dry_title)" "$(t dry_text "$SIM_ROOT" "$LOGFILE")"
  fi
  main_loop
  log "fim"
  $DRY_RUN && cleanup_sim
}

trap 'cleanup_sim' EXIT INT TERM
main "$@"
