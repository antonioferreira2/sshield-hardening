#!/usr/bin/env bash
# =============================================================================
#  SSHield  —  Multi-distro SSH hardening assistant
#  Ubuntu/Debian and RHEL/CentOS/AlmaLinux/Rocky
#
#  Author : António Lourenço Ferreira
#  Version: 1.2.3
#  License: MIT
#
#  Quick start:
#     sudo ./sshield.sh              # interactive menu
#     sudo ./sshield.sh --status     # read-only report (cron/CI)
#     ./sshield.sh --vectors         # escalation vectors recap
#     ./sshield.sh --monitor         # live dashboard
#     ./sshield.sh --dry-run         # simulation, changes nothing
#
#  What it does: backup, port 2222, no root login, key-only auth, validation
#  with sshd -t, UFW with rate-limit, detection of ssh.socket (Ubuntu 22.10+)
#  and sshd_config.d/50-cloud-init.conf, extras (fail2ban, updates) and undo.
# =============================================================================
set -uo pipefail

VERSION="1.2.3"
AUTHOR="António Lourenço Ferreira"
PROG="SSHield"

SSHD_CONFIG="/etc/ssh/sshd_config"
DROPIN_DIR="/etc/ssh/sshd_config.d"
DROPIN="$DROPIN_DIR/99-hardening.conf"
BACKUP_DIR="/var/backups/sshield"
SOCKET_DIR="/etc/systemd/system/ssh.socket.d"
SOCKET_CONF="$SOCKET_DIR/99-sshield.conf"
LOGFILE="/var/log/sshield.log"
STATE_DIR="/var/lib/sshield"
GUARD_FILE="$STATE_DIR/guard"
# Segundos até ao restauro automático (10 min). SSHIELD_GUARD_SECONDS é só
# para testar a guarda sem esperar 10 minutos.
GUARD_SECS="${SSHIELD_GUARD_SECONDS:-600}"
SSH_PORT="2222"

DRY_RUN=false
STATUS_ONLY=false
GUARD_CANCEL=false
GUARD_RESTORE=""
MONITOR_ONLY=false
UI_LANG="en"
UI="text"
VERBOSE="${VERBOSE:-0}"

# Paleta: cores ANSI standard (legíveis em fundo claro e escuro).
# Sem cores se NO_COLOR estiver definido ou a saída não for um terminal.
if [ -t 1 ] && [ -z "${NO_COLOR:-}" ]; then
  MON_C0=$'\033[0m'
  MON_CB=$'\033[1m'
  MON_CDIM=$'\033[2m'
  MON_CCY=$'\033[36m'
  MON_CG=$'\033[32m'
  MON_CY=$'\033[33m'
  MON_CR=$'\033[31m'
  MON_CE=$'\033[2m'
else
  MON_C0=""; MON_CB=""; MON_CDIM=""; MON_CCY=""; MON_CG=""; MON_CY=""; MON_CR=""; MON_CE=""
fi
UI_H="${MON_CB}${MON_CCY}"; UI_0="$MON_C0"

# Nome com que o programa foi invocado ("./sshield.sh" ou "sshield" no PATH) e
# caminho absoluto, para os avisos que pedem root com sudo.
case "$0" in
  */*) SELF_CMD="./$(basename "$0")"; SELF_ABS="$(cd "$(dirname "$0")" 2>/dev/null && pwd)/$(basename "$0")" ;;
  *) SELF_CMD="$0"; SELF_ABS="$(command -v "$0" 2>/dev/null || printf '%s' "$0")" ;;
 esac
SIM_ROOT=""
SIM_DISTRO=""
BK_DIR=""
ADMIN_USER=""

# Camada multi-distro (preenchida por detect_distro/detect_tools)
DISTRO_ID="unknown"
DISTRO_LIKE=""
DISTRO_NAME="unknown"
DISTRO_VER=""
SUPPORTED=0
FAMILY="unknown"       # debian | rhel
PKG=""                 # apt | dnf | yum
FIREWALL="none"        # ufw | firewalld | none
SELINUX="Absent"       # Enforcing | Permissive | Disabled | Absent

declare -A MSG_PT=() MSG_EN=() MSG_FR=() MSG_ES=()
# Inglês é o idioma principal: as traduções são opcionais e caem para o inglês.
_msg() {
  MSG_PT["$1"]="$2"; MSG_EN["$1"]="$3"
  [ "$#" -ge 4 ] && MSG_FR["$1"]="$4"
  [ "$#" -ge 5 ] && MSG_ES["$1"]="$5"
  return 0
}

t() {
  local key="$1"; shift
  local str
  case "$UI_LANG" in
    pt) str="${MSG_PT[$key]:-}" ;;
    fr) str="${MSG_FR[$key]:-}" ;;
    es) str="${MSG_ES[$key]:-}" ;;
    *)  str="" ;;
  esac
  # cadeia de recurso: idioma pedido -> inglês -> português -> chave
  [ -n "$str" ] || str="${MSG_EN[$key]:-${MSG_PT[$key]:-$key}}"
  # O formato vem dos textos internos (nunca do utilizador): é intencional.
  # shellcheck disable=SC2059
  if [ "$#" -gt 0 ]; then printf "$str" "$@"; else printf '%b' "$str"; fi
}

# -----------------------------------------------------------------------------
# Textos / Texts
# -----------------------------------------------------------------------------
_msg menu_title "SSHield %s — Assistente SSH" "SSHield %s — SSH assistant" \
  "SSHield %s — assistant SSH" "SSHield %s — asistente SSH"
_msg menu_text "Utilizador: %s   |   Ficheiro: %s\nEscolhe uma opção. Nada é alterado sem confirmação." \
  "User: %s   |   Config: %s\nPick an option. Nothing changes without confirmation." \
  "Utilisateur : %s   |   Fichier : %s\nChoisissez une option. Rien n'est modifié sans confirmation." "Usuario: %s   |   Fichero: %s\nElige una opción. Nada cambia sin confirmación."

_msg m_status "Verificar estado (só lê)" "Check status (read-only)" \
  "Vérifier l'état (lecture seule)" "Comprobar estado (solo lectura)"
_msg m_status_d "Relatório ✅/❌/⚠️ de todos os controlos" "✅/❌/⚠️ report of every control" \
  "Rapport ✅/❌/⚠️ de tous les contrôles" "Informe ✅/❌/⚠️ de todos los controles"
_msg m_vectors "Vectores de escalada (resumo)" "Escalation vectors (recap)" \
  "Vecteurs d'escalade (résumé)" "Vectores de escalada (resumen)"
_msg m_vectors_d "Os seis vectores, com o estado de cada um" \
  "The six vectors, with each one's current state" \
  "Les six vecteurs, avec l'état de chacun" "Los seis vectores, con el estado de cada uno"
_msg m_all "Aplicar tudo (guiado)" "Apply everything (guided)" \
  "Tout appliquer (guidé)" "Aplicar todo (guiado)"
_msg m_all_d "Executa os passos por ordem, a confirmar cada um" "Runs the steps in order, confirming each one" \
  "Exécute les étapes dans l'ordre, avec confirmation" "Ejecuta los pasos en orden, confirmando cada uno"
_msg m_backup "Backup + 99-hardening.conf" "Backup + 99-hardening.conf" \
  "Sauvegarde + 99-hardening.conf" "Copia + 99-hardening.conf"
_msg m_backup_d "Guarda o sshd_config e cria o ficheiro de endurecimento" "Saves sshd_config and creates the hardening file" \
  "Sauvegarde sshd_config et crée le fichier de durcissement" "Guarda sshd_config y crea el fichero de endurecimiento"
_msg m_port "Mudar a porta para 2222" "Change the port to 2222" \
  "Passer le port à 2222" "Cambiar el puerto a 2222"
_msg m_port_d "Porta nova, com tratamento do ssh.socket" "New port, handling ssh.socket" \
  "Nouveau port, avec gestion de ssh.socket" "Puerto nuevo, con gestión de ssh.socket"
_msg m_root "Desativar login de root" "Disable root login" \
  "Désactiver la connexion root" "Desactivar el login de root"
_msg m_root_d "PermitRootLogin no" "PermitRootLogin no" \
  "PermitRootLogin no" "PermitRootLogin no"
_msg m_keys "Autenticação só por chave" "Key-only authentication" \
  "Authentification par clé uniquement" "Autenticación solo con clave"
_msg m_keys_d "PasswordAuthentication no + KbdInteractive no" "PasswordAuthentication no + KbdInteractive no" \
  "PasswordAuthentication no + KbdInteractive no" "PasswordAuthentication no + KbdInteractive no"
_msg m_validate "Validar (sshd -t) + firewall 2222" "Validate (sshd -t) + firewall 2222" \
  "Valider (sshd -t) + pare-feu 2222" "Validar (sshd -t) + cortafuegos 2222"
_msg m_validate_d "Sintaxe válida e rate-limit da porta nova" "Valid syntax and rate-limit on the new port" \
  "Syntaxe valide et limite de débit sur le nouveau port" "Sintaxis válida y límite de tasa en el puerto nuevo"
_msg m_verify "Verificar configuração ativa" "Check the active configuration" \
  "Vérifier la configuration active" "Comprobar la configuración activa"
_msg m_verify_d "sshd -T e portas em escuta" "sshd -T and listening ports" \
  "sshd -T et ports en écoute" "sshd -T y puertos a la escucha"
_msg m_close22 "Fechar a porta 22" "Close port 22" \
  "Fermer le port 22" "Cerrar el puerto 22"
_msg m_close22_d "Só depois de entrares pela 2222 numa 2.ª sessão" "Only after logging in on 2222 from a second session" \
  "Seulement après un essai en 2e session sur 2222" "Solo tras probar el 2222 en una 2.ª sesión"
_msg m_extras "Extras recomendados" "Recommended extras" \
  "Extras recommandés" "Extras recomendados"
_msg m_extras_d "Firewall, fail2ban, atualizações, afinação" "Firewall, fail2ban, updates, tuning" \
  "Pare-feu, fail2ban, mises à jour, réglages" "Cortafuegos, fail2ban, actualizaciones, ajustes"
_msg m_undo "Desfazer (repor backup)" "Undo (restore backup)" \
  "Annuler (restaurer la sauvegarde)" "Deshacer (restaurar copia)"
_msg m_undo_d "Volta à configuração original" "Back to the original configuration" \
  "Retour à la configuration d'origine" "Vuelve a la configuración original"
_msg m_lang "Idioma: português" "Language: English" \
  "Langue : français" "Idioma: español"
_msg m_lang_d "Roda en → pt → fr → es" "Cycles en → pt → fr → es" \
  "Passe en → pt → fr → es" "Rota en → pt → fr → es"
_msg m_exit "Sair" "Exit" \
  "Quitter" "Salir"
_msg m_exit_d "Fechar o SSHield" "Close SSHield" \
  "Fermer SSHield" "Cerrar SSHield"

_msg b_ok "OK" "OK" \
  "OK" "OK"
_msg b_continue "Continuar" "Continue" \
  "Continuer" "Continuar"
_msg b_yes "Sim" "Yes" \
  "Oui" "Sí"
_msg b_no "Não" "No" \
  "Non" "No"
_msg b_cancel "Cancelar" "Cancel" \
  "Annuler" "Cancelar"
_msg b_y "S" "Y" \
  "O" "S"
_msg b_n "n" "n" \
  "n" "n"

_msg dry_title "Modo de simulação (--dry-run)" "Simulation mode (--dry-run)" \
  "Mode simulation (--dry-run)" "Modo simulación (--dry-run)"
_msg dry_text "Nada será alterado no sistema.\n\nOs ficheiros são escritos numa cópia temporária:\n%s\n\nO log da simulação fica em:\n%s" \
  "Nothing on this system will be changed.\n\nFiles are written to a temporary copy:\n%s\n\nSimulation log:\n%s" \
  "Rien ne sera modifié sur le système.\n\nLes fichiers sont écrits dans une copie temporaire :\n%s\n\nLe journal de la simulation est dans :\n%s" "No se cambiará nada en el sistema.\n\nLos ficheros se escriben en una copia temporal:\n%s\n\nEl registro de la simulación está en:\n%s"
_msg need_root_t "Precisas de sudo" "sudo is required" \
  "sudo est requis" "Se necesita sudo"
_msg err_opt "Opção desconhecida: %s" "Unknown option: %s" \
  "Option inconnue : %s" "Opción desconocida: %s"
_msg err_sim "A opção --sim-distro só funciona com --dry-run" \
  "--sim-distro requires --dry-run" \
  "L'option --sim-distro exige --dry-run" "--sim-distro requiere --dry-run"
_msg err_interval "A opção --interval precisa de um número inteiro entre %s e %s (recebi: %s)" \
  "Option --interval needs an integer between %s and %s (got: %s)" \
  "L'option --interval attend un entier entre %s et %s (reçu : %s)" "La opción --interval necesita un entero entre %s y %s (recibido: %s)"
_msg err_guard_dir "A opção --restore-guard precisa do caminho de um snapshot existente (uma pasta com sshd_config, ex.: /var/backups/sshield/2026-01-01-120000)" \
  "Option --restore-guard needs an existing snapshot path (a folder with sshd_config, e.g. /var/backups/sshield/2026-01-01-120000)" \
  "L'option --restore-guard attend le chemin d'un snapshot existant (un dossier avec sshd_config, ex. : /var/backups/sshield/2026-01-01-120000)" "La opción --restore-guard necesita la ruta de un snapshot existente (una carpeta con sshd_config, ej.: /var/backups/sshield/2026-01-01-120000)"
_msg need_root_text "Este script altera a configuração do SSH e as regras da firewall.\nCorre assim:\n\n    sudo ./sshield.sh" \
  "This script changes SSH configuration and firewall rules.\nRun it like this:\n\n    sudo ./sshield.sh" \
  "Ce script modifie la configuration SSH et les règles du pare-feu.\nLancez-le ainsi :\n\n    sudo ./sshield.sh" "Este script cambia la configuración de SSH y las reglas del cortafuegos.\nEjecútalo así:\n\n    sudo ./sshield.sh"
_msg unsupported_t "Distribuição não suportada" "Unsupported distribution" \
  "Distribution non prise en charge" "Distribución no soportada"
_msg unsupported_text "Detetei: %s\n\nO SSHield suporta a família Debian (Ubuntu, Debian, Mint, Pop, Kali...) e a família RHEL (RHEL, CentOS, AlmaLinux, Rocky, Fedora, Oracle).\nNesta distribuição podes usar apenas:\n\n    ./sshield.sh --status    (relatório, não altera nada)" \
  "Detected: %s\n\nSSHield supports the Debian family (Ubuntu, Debian, Mint, Pop, Kali...) and the RHEL family (RHEL, CentOS, AlmaLinux, Rocky, Fedora, Oracle).\nOn this distribution you can only use:\n\n    ./sshield.sh --status    (report, changes nothing)" \
  "Détectée : %s\n\nSSHield prend en charge la famille Debian (Ubuntu, Debian, Mint, Pop, Kali...) et la famille RHEL (RHEL, CentOS, AlmaLinux, Rocky, Fedora, Oracle).\nSur cette distribution, vous pouvez seulement utiliser :\n\n    ./sshield.sh --status    (rapport, ne modifie rien)" "Detectada: %s\n\nSSHield soporta la familia Debian (Ubuntu, Debian, Mint, Pop, Kali...) y la familia RHEL (RHEL, CentOS, AlmaLinux, Rocky, Fedora, Oracle).\nEn esta distribución solo puedes usar:\n\n    ./sshield.sh --status    (informe, no cambia nada)"
_msg no_sshd_t "OpenSSH não encontrado" "OpenSSH not found" \
  "OpenSSH introuvable" "OpenSSH no encontrado"
_msg no_sshd_text "O servidor SSH (sshd) não está instalado.\nInstala com:  sudo apt install openssh-server   (Debian/Ubuntu)\n              sudo dnf install openssh-server   (RHEL family)" \
  "The SSH server (sshd) is not installed.\nInstall it with:  sudo apt install openssh-server   (Debian/Ubuntu)\n                 sudo dnf install openssh-server   (RHEL family)" \
  "Le serveur SSH (sshd) n'est pas installé.\nInstallez-le avec :  sudo apt install openssh-server   (Debian/Ubuntu)\n                      sudo dnf install openssh-server   (famille RHEL)" "El servidor SSH (sshd) no está instalado.\nInstálalo con:  sudo apt install openssh-server   (Debian/Ubuntu)\n                sudo dnf install openssh-server   (familia RHEL)"

_msg s_backup_title "Passo 1 — Backup e ficheiro de endurecimento" "Step 1 — Backup and hardening file" \
  "Étape 1 — Sauvegarde et fichier de durcissement" "Paso 1 — Copia y fichero de endurecimiento"
_msg s_backup_what "Vou guardar uma cópia de:\n\n  %s\n  %s\n\nDepois crio (ou atualizo) o ficheiro:\n\n  %s\n\nEste ficheiro é incluído automaticamente pelo OpenSSH e é o único que o SSHield altera. O original nunca é apagado." \
  "I will save a copy of:\n\n  %s\n  %s\n\nThen create (or update):\n\n  %s\n\nOpenSSH includes this file automatically and it is the only file SSHield edits. The original is never deleted." \
  "Je vais enregistrer une copie de :\n\n  %s\n  %s\n\nPuis créer (ou mettre à jour) :\n\n  %s\n\nOpenSSH inclut ce fichier automatiquement et c'est le seul fichier que SSHield modifie. L'original n'est jamais supprimé." "Voy a guardar una copia de:\n\n  %s\n  %s\n\nLuego crear (o actualizar):\n\n  %s\n\nOpenSSH incluye este fichero automáticamente y es el único que SSHield edita. El original nunca se borra."
_msg s_backup_done "Backup criado em:\n%s\n\nFicheiro de endurecimento:\n%s" \
  "Backup created in:\n%s\n\nHardening file:\n%s" \
  "Sauvegarde créée dans :\n%s\n\nFichier de durcissement :\n%s" "Copia creada en:\n%s\n\nFichero de endurecimiento:\n%s"
_msg s_backup_err "Não consegui criar o backup. Nada foi alterado." "Could not create the backup. Nothing was changed." \
  "Impossible de créer la sauvegarde. Rien n'a été modifié." "No se pudo crear la copia. No se cambió nada."

_msg s_port_title "Passo 2 — Mudar a porta para 2222" "Step 2 — Change the port to 2222" \
  "Étape 2 — Passer le port à 2222" "Paso 2 — Cambiar el puerto a 2222"
_msg s_port_what "A porta 22 é a mais atacada da internet. Vou passar o SSH para a 2222.\n\nAntes de reiniciar, abro a 2222 na firewall (se o UFW estiver ativo), para não cortar a ligação.\n\nIMPORTANTE: no Ubuntu 22.10+ o SSH pode estar em modo 'socket'. Nesse caso a linha Port é ignorada — o SSHield deteta isso e cria o override correto." \
  "Port 22 is the most attacked port on the internet. I will move SSH to 2222.\n\nBefore restarting I open 2222 in the firewall (if UFW is active), so you are not locked out.\n\nIMPORTANT: on Ubuntu 22.10+ SSH may run in 'socket' mode. The Port line is then ignored — SSHield detects this and writes the correct override." \
  "Le port 22 est le plus attaqué d'internet. Je vais déplacer SSH sur 2222.\n\nAvant de redémarrer, j'ouvre 2222 dans le pare-feu (si UFW est actif), pour que vous ne soyez pas bloqué.\n\nIMPORTANT : sur Ubuntu 22.10+, SSH peut fonctionner en mode 'socket'. La ligne Port est alors ignorée — SSHield le détecte et écrit l'override correct." "El puerto 22 es el más atacado de internet. Voy a mover SSH al 2222.\n\nAntes de reiniciar abro el 2222 en el cortafuegos (si UFW está activo), para que no te quedes fuera.\n\nIMPORTANTE: en Ubuntu 22.10+ SSH puede funcionar en modo 'socket'. La línea Port se ignora entonces — SSHield lo detecta y escribe el override correcto."
_msg s_port_done "Porta configurada: %s\nModo socket: %s\n\nAbre JÁ uma segunda sessão de teste:\n\n    ssh -p %s %s@<o-teu-servidor>\n\nNão feches esta sessão até confirmares que a nova funciona." \
  "Port set: %s\nSocket mode: %s\n\nOpen a second test session NOW:\n\n    ssh -p %s %s@<your-server>\n\nDo not close this session until the new one works." \
  "Port défini : %s\nMode socket : %s\n\nOuvrez MAINTENANT une seconde session de test :\n\n    ssh -p %s %s@<votre-serveur>\n\nNe fermez pas cette session avant que la nouvelle fonctionne." "Puerto definido: %s\nModo socket: %s\n\nAbre AHORA una segunda sesión de prueba:\n\n    ssh -p %s %s@<tu-servidor>\n\nNo cierres esta sesión hasta que funcione la nueva."
_msg s_port_socket_yes "sim (ssh.socket)" "yes (ssh.socket)" \
  "oui (ssh.socket)" "sí (ssh.socket)"
_msg s_port_socket_no "não (sshd normal)" "no (regular sshd)" \
  "non (sshd classique)" "no (sshd normal)"
_msg s_port_err "Não consegui alterar a porta. Vê o log: %s" "Could not change the port. See the log: %s" \
  "Impossible de changer le port. Voir le journal : %s" "No se pudo cambiar el puerto. Ver el registro: %s"
_msg s_write_err "Não consegui escrever a configuração. Vê o log: %s" \
  "Could not write the configuration. See the log: %s" \
  "Impossible d'écrire la configuration. Voir le journal : %s" "No se pudo escribir la configuración. Ver el registro: %s"

_msg s_root_title "Passo 3 — Desativar o login de root" "Step 3 — Disable root login" \
  "Étape 3 — Désactiver la connexion root" "Paso 3 — Desactivar el login de root"
_msg s_root_what "O root é o utilizador que todos os ataques tentam primeiro.\n\nVou definir:  PermitRootLogin no\n\nPara continuares a administrar, precisas de outro utilizador com sudo e com chave SSH. Vou verificar a chave de '%s' antes de aplicar." \
  "root is the account every attack tries first.\n\nI will set:  PermitRootLogin no\n\nTo keep administering the server you need another user with sudo and an SSH key. I will check the key for '%s' before applying." \
  "root est le compte que chaque attaque essaie en premier.\n\nJe vais définir :  PermitRootLogin no\n\nPour continuer à administrer le serveur, il vous faut un autre utilisateur avec sudo et une clé SSH. Je vérifie la clé de '%s' avant d'appliquer." "root es la cuenta que todo ataque prueba primero.\n\nVoy a poner:  PermitRootLogin no\n\nPara seguir administrando el servidor necesitas otro usuario con sudo y una clave SSH. Compruebo la clave de '%s' antes de aplicar."
_msg no_key_t "Sem chave SSH — operação cancelada" "No SSH key — cancelled" \
  "Aucune clé SSH — annulé" "Sin clave SSH — cancelado"
_msg no_key_text "O utilizador '%s' não tem nenhuma chave pública em:\n\n  %s\n\nSem chave, desativar a password ou o root deixa-te fora do servidor. Nada foi alterado.\n\nComo resolver (no teu computador):\n\n  ssh-keygen -t ed25519\n  ssh-copy-id %s@<o-teu-servidor>\n\nDepois volta a correr o SSHield." \
  "User '%s' has no public key in:\n\n  %s\n\nWithout a key, disabling passwords or root locks you out. Nothing was changed.\n\nHow to fix it (on your computer):\n\n  ssh-keygen -t ed25519\n  ssh-copy-id %s@<your-server>\n\nThen run SSHield again." \
  "L'utilisateur '%s' n'a pas de clé publique dans :\n\n  %s\n\nSans clé, désactiver les mots de passe ou root vous enferme dehors. Rien n'a été modifié.\n\nComment corriger (sur votre ordinateur) :\n\n  ssh-keygen -t ed25519\n  ssh-copy-id %s@<votre-serveur>\n\nRelancez ensuite SSHield." "El usuario '%s' no tiene clave pública en:\n\n  %s\n\nSin clave, desactivar contraseñas o root te deja fuera. No se cambió nada.\n\nCómo arreglarlo (en tu ordenador):\n\n  ssh-keygen -t ed25519\n  ssh-copy-id %s@<tu-servidor>\n\nLuego vuelve a ejecutar SSHield."
_msg s_root_done "PermitRootLogin = no.\n\nO utilizador '%s' tem chave e pode entrar com sudo." \
  "PermitRootLogin = no.\n\nUser '%s' has a key and can log in with sudo." \
  "PermitRootLogin = no.\n\nL'utilisateur '%s' a une clé et peut se connecter avec sudo." "PermitRootLogin = no.\n\nEl usuario '%s' tiene clave y puede entrar con sudo."

_msg s_keys_title "Passo 4 — Autenticação só por chave" "Step 4 — Key-only authentication" \
  "Étape 4 — Authentification par clé uniquement" "Paso 4 — Autenticación solo con clave"
_msg s_keys_what "As passwords podem ser adivinhadas; uma chave privada de 255 bits não.\n\nVou definir:\n\n  PasswordAuthentication no\n  KbdInteractiveAuthentication no\n  PubkeyAuthentication yes\n\nVerifiquei a chave de '%s' antes de continuar. As ligações abertas mantêm-se; só as novas é que passam a exigir chave." \
  "Passwords can be guessed; a 255-bit private key cannot.\n\nI will set:\n\n  PasswordAuthentication no\n  KbdInteractiveAuthentication no\n  PubkeyAuthentication yes\n\nI checked the key for '%s' first. Open sessions stay; only new ones require a key." \
  "Un mot de passe peut être deviné ; une clé privée de 255 bits non.\n\nJe vais définir :\n\n  PasswordAuthentication no\n  KbdInteractiveAuthentication no\n  PubkeyAuthentication yes\n\nJ'ai d'abord vérifié la clé de '%s'. Les sessions ouvertes restent ; seules les nouvelles exigent une clé." "Una contraseña se adivina; una clave privada de 255 bits no.\n\nVoy a poner:\n\n  PasswordAuthentication no\n  KbdInteractiveAuthentication no\n  PubkeyAuthentication yes\n\nComprobé antes la clave de '%s'. Las sesiones abiertas se mantienen; solo las nuevas exigen clave."
_msg s_keys_done "Passwords desativadas. A partir de agora só entra quem tiver chave." \
  "Passwords disabled. From now on only key holders can log in." \
  "Mots de passe désactivés. Désormais, seuls les détenteurs d'une clé peuvent se connecter." "Contraseñas desactivadas. A partir de ahora solo entran quienes tengan clave."

_msg s_validate_title "Passo 5 — Validar e proteger a porta" "Step 5 — Validate and protect the port" \
  "Étape 5 — Valider et protéger le port" "Paso 5 — Validar y proteger el puerto"
_msg s_validate_what "Duas coisas antes de confiar na configuração:\n\n1. 'sshd -t' confirma que a sintaxe está correta. Se falhar, reponho o backup e reinicio com ele.\n2. Se houver firewall ativo (UFW ou firewalld), abro a porta com limite: 6 ligações por minuto em vez de um allow aberto." \
  "Two things before trusting the configuration:\n\n1. 'sshd -t' checks the syntax. If it fails I restore the backup and restart with it.\n2. If an active firewall is present (UFW or firewalld) I open the port rate-limited: 6 connections per minute instead of a plain allow." \
  "Deux choses avant de faire confiance à la configuration :\n\n1. 'sshd -t' vérifie la syntaxe. En cas d'échec, je restaure la sauvegarde et redémarre avec elle.\n2. Si un pare-feu actif est présent (UFW ou firewalld), j'ouvre le port avec une limite : 6 connexions par minute au lieu d'une autorisation simple." "Dos cosas antes de fiarme de la configuración:\n\n1. 'sshd -t' comprueba la sintaxis. Si falla, restauro la copia y reinicio con ella.\n2. Si hay un cortafuegos activo (UFW o firewalld), abro el puerto con límite: 6 conexiones por minuto en vez de permitir sin más."
_msg s_validate_ok "Sintaxe válida (sshd -t).\n%s\nServiço reiniciado." \
  "Valid syntax (sshd -t).\n%s\nService restarted." \
  "Syntaxe valide (sshd -t).\n%s\nService redémarré." "Sintaxis válida (sshd -t).\n%s\nServicio reiniciado."
_msg s_validate_ok_sim "Sintaxe válida (sshd -t).\n%s\nSimulação: nada foi reiniciado." \
  "Valid syntax (sshd -t).\n%s\nSimulation: nothing was restarted." \
  "Syntaxe valide (sshd -t).\n%s\nSimulation : rien n'a été redémarré." "Sintaxis válida (sshd -t).\n%s\nSimulación: no se reinició nada."
_msg s_validate_bad "A configuração NÃO passou no 'sshd -t':\n\n%s" \
  "The configuration FAILED 'sshd -t':\n\n%s" \
  "La configuration a ÉCHOUÉ à 'sshd -t' :\n\n%s" "La configuración FALLÓ en 'sshd -t':\n\n%s"
_msg s_no_restart "Não reiniciei o serviço: o SSH em execução não foi tocado." \
  "I did not restart the service: your running SSH was not touched." \
  "Je n'ai pas redémarré le service : votre SSH en cours n'a pas été touché." "No reinicié el servicio: tu SSH en marcha no se tocó."
_msg s_rolled_back "Repus a configuração anterior e reiniciei com ela." \
  "I restored the previous configuration and restarted with it." \
  "J'ai restauré la configuration précédente et redémarré avec elle." "Restauré la configuración anterior y reinicié con ella."
_msg s_rollback_fail "Não consegui repor o backup sozinho.\nUsa 'Desfazer' ou repõe à mão a partir de:\n%s\n\nLog: %s" \
  "I could not restore the backup automatically.\nUse 'Undo' or restore by hand from:\n%s\n\nLog: %s" \
  "Je n'ai pas pu restaurer la sauvegarde automatiquement.\nUtilisez 'Annuler' ou restaurez à la main depuis :\n%s\n\nJournal : %s" "No pude restaurar la copia automáticamente.\nUsa 'Deshacer' o restaura a mano desde:\n%s\n\nRegistro: %s"
_msg s_verify_bad "O estado efetivo ficou diferente do pretendido:\n\n%s" \
  "The effective state does not match what was intended:\n\n%s" \
  "L'état effectif ne correspond pas à ce qui était prévu :\n\n%s" "El estado efectivo no coincide con lo esperado:\n\n%s"
_msg s_verify_nolisten "  • nada à escuta na porta %s" "  • nothing listening on port %s" \
  "  • rien à l'écoute sur le port %s" "  • nada a la escucha en el puerto %s"
_msg s_verify_nobk "Sem snapshot desta sessão para repor. Confirma à mão e vê o log: %s" \
  "No snapshot from this session to restore. Check by hand and see the log: %s" \
  "Aucun instantané de cette session à restaurer. Vérifie à la main et regarde le journal : %s" \
  "No hay copia de esta sesión que restaurar. Compruébalo a mano y mira el registro: %s"
_msg s_guard_t "Guarda anti-lockout" "Anti-lockout guard" \
  "Garde anti-verrouillage" "Guarda anti-bloqueo"
_msg s_guard_armed "Guarda armada: daqui a %s minutos o SSHield repõe o snapshot %s e volta a abrir a porta 22, a menos que a canceles." \
  "Guard armed: in %s minutes SSHield restores snapshot %s and reopens port 22, unless you cancel it." \
  "Garde armée : dans %s minutes, SSHield restaure l'instantané %s et rouvre le port 22, sauf si vous l'annulez." \
  "Guarda armada: dentro de %s minutos SSHield restaura la copia %s y vuelve a abrir el puerto 22, salvo que la canceles."
_msg s_guard_q "Já entras pela porta %s numa segunda sessão? Se sim, cancelo a guarda agora." \
  "Can you still log in on port %s from a second session? If so, I cancel the guard now." \
  "Pouvez-vous encore vous connecter sur le port %s depuis une seconde session ? Si oui, j'annule la garde maintenant." \
  "¿Puedes entrar todavía por el puerto %s desde una segunda sesión? Si sí, cancelo la guarda ahora."
_msg s_guard_cancelled "Guarda cancelada: já não há restauro automático pendente." \
  "Guard cancelled: no automatic restore is pending." \
  "Garde annulée : plus de restauration automatique en attente." \
  "Guarda cancelada: ya no hay restauración automática pendiente."
_msg s_guard_kept "Guarda mantida. Cancela quando confirmares o acesso: sshield --cancel-guard" \
  "Guard kept. Cancel it once you confirm access: sshield --cancel-guard" \
  "Garde maintenue. Annulez-la quand vous aurez confirmé l'accès : sshield --cancel-guard" \
  "Guarda mantenida. Cancélala cuando confirmes el acceso: sshield --cancel-guard"
_msg s_guard_nosystemd "Este sistema não tem systemd-run/systemctl: sem poder agendar o restauro automático não faço esta alteração, para não te trancar fora." \
  "This system has no systemd-run/systemctl: without the scheduled restore I will not make this change, so you cannot be locked out." \
  "Ce système n'a pas systemd-run/systemctl : sans la restauration planifiée, je ne fais pas cette modification, pour ne pas vous verrouiller dehors." \
  "Este sistema no tiene systemd-run/systemctl: sin la restauración programada no hago este cambio, para no dejarte fuera."
_msg s_guard_fired "Guarda disparada: repus %s e voltei a abrir a porta 22." \
  "Guard fired: I restored %s and reopened port 22." \
  "Garde déclenchée : j'ai restauré %s et rouvert le port 22." \
  "Guarda disparada: restauré %s y volví a abrir el puerto 22."
_msg s_guard_fire_fail "Guarda disparada mas não consegui repor tudo; vê %s." \
  "Guard fired but I could not restore everything; see %s." \
  "Garde déclenchée mais je n'ai pas tout restauré ; voir %s." \
  "Guarda disparada pero no pude restaurarlo todo; mira %s."
_msg s_preview_hint "Vais aplicar exactamente isto (diff -u: - atual, + novo):" \
  "This is exactly what will change (diff -u: - current, + new):" \
  "Voici exactement ce qui va changer (diff -u : - actuel, + nouveau) :" \
  "Esto es exactamente lo que va a cambiar (diff -u: - actual, + nuevo):"
_msg s_preview_none "Nenhum ficheiro muda neste passo." "No file changes in this step." \
  "Aucun fichier ne change à cette étape." "Ningún fichero cambia en este paso."
_msg s_validate_firewall_off "UFW não está instalado/ativo — salto a parte da firewall. Podes ativá-lo em Extras." \
  "UFW is not installed/active — skipping the firewall part. You can enable it under Extras." \
  "UFW n'est pas installé/actif — je saute la partie pare-feu. Vous pouvez l'activer dans Extras." "UFW no está instalado/activo — me salto la parte del cortafuegos. Puedes activarlo en Extras."
_msg s_restart_fail_t "O serviço não reiniciou" "Service did not restart" \
  "Le service n'a pas redémarré" "El servicio no se reinició"
_msg s_restart_fail_text "O 'sshd -t' passou, mas o serviço não reiniciou.\n\nVê:  systemctl status ssh\nLog:  %s\n\nO backup está em %s e podes repor com a opção Desfazer." \
  "'sshd -t' passed but the service did not restart.\n\nCheck:  systemctl status ssh\nLog:  %s\n\nBackup is in %s and you can restore it with Undo." \
  "'sshd -t' a réussi mais le service n'a pas redémarré.\n\nVérifiez :  systemctl status ssh\nJournal :  %s\n\nLa sauvegarde est dans %s et vous pouvez la restaurer avec Annuler." "'sshd -t' pasó pero el servicio no se reinició.\n\nComprueba:  systemctl status ssh\nRegistro:  %s\n\nLa copia está en %s y puedes restaurarla con Deshacer."

_msg s_verify_title "Passo 6 — Configuração ativa" "Step 6 — Active configuration" \
  "Étape 6 — Configuration active" "Paso 6 — Configuración activa"
_msg s_verify_what "Mostro o que o sshd está mesmo a usar (sshd -T) e quem está à escuta (ss -tulpn). Se a porta efetiva não for %s, algo anterior está a ganhar — normalmente um ficheiro em sshd_config.d." \
  "Here is what sshd is really using (sshd -T) and who is listening (ss -tulpn). If the effective port is not %s, something earlier is winning — usually a file in sshd_config.d." \
  "Voici ce que sshd utilise réellement (sshd -T) et qui écoute (ss -tulpn). Si le port effectif n'est pas %s, quelque chose d'autre gagne — souvent un fichier dans sshd_config.d." "Esto es lo que sshd usa de verdad (sshd -T) y quién escucha (ss -tulpn). Si el puerto efectivo no es %s, algo anterior gana — normalmente un fichero de sshd_config.d."

_msg s_close_title "Passo 7 — Fechar a porta 22" "Step 7 — Close port 22" \
  "Étape 7 — Fermer le port 22" "Paso 7 — Cerrar el puerto 22"
_msg s_close_what "Só faças isto depois de entrares pela porta %s numa SEGUNDA janela e confirmares que funciona.\n\nVou remover as regras da porta 22 no UFW. As sessões abertas na 22 não caem, mas as novas deixam de entrar.\n\nPara confirmar, escreve a porta nova: %s" \
  "Only do this after logging in on port %s from a SECOND window and confirming it works.\n\nI will remove the port 22 rules from UFW. Open sessions on 22 stay, new ones stop.\n\nTo confirm, type the new port: %s" \
  "Ne le faites qu'après vous être connecté sur le port %s depuis une SECONDE fenêtre et avoir confirmé que cela fonctionne.\n\nJe vais retirer les règles du port 22 d'UFW. Les sessions ouvertes sur 22 restent, les nouvelles s'arrêtent.\n\nPour confirmer, tapez le nouveau port : %s" "Hazlo solo después de entrar por el puerto %s desde una SEGUNDA ventana y confirmar que funciona.\n\nVoy a quitar las reglas del puerto 22 de UFW. Las sesiones abiertas en el 22 se mantienen; las nuevas se cortan.\n\nPara confirmar, escribe el puerto nuevo: %s"
_msg s_close_prompt "Para confirmar que já entras pela porta nova, escreve-a aqui (ex.: %s):" \
  "To confirm you can already log in on the new port, type it here (e.g. %s):" \
  "Pour confirmer que vous pouvez déjà vous connecter sur le nouveau port, tapez-le ici (ex. %s) :" "Para confirmar que ya puedes entrar por el puerto nuevo, escríbelo aquí (p. ej. %s):"
_msg s_close_bad "Cancelado — o valor não corresponde a %s. A porta 22 continua aberta." \
  "Cancelled — the value does not match %s. Port 22 is still open." \
  "Annulé — la valeur ne correspond pas à %s. Le port 22 reste ouvert." "Cancelado — el valor no coincide con %s. El puerto 22 sigue abierto."
_msg s_close_done "Regras da porta 22 removidas.\nNão feches esta sessão até testares uma ligação nova pela %s." \
  "Port 22 rules removed.\nDo not close this session until you test a new connection on %s." \
  "Règles du port 22 retirées.\nNe fermez pas cette session avant d'avoir testé une nouvelle connexion sur %s." "Reglas del puerto 22 eliminadas.\nNo cierres esta sesión hasta probar una conexión nueva por el %s."
_msg s_close_noufw "O UFW não está ativo. Não há regras para remover; garante que o router/firewall da cloud também não expõe a 22." \
  "UFW is not active. No rules to remove; make sure your router/cloud firewall does not expose 22 either." \
  "UFW n'est pas actif. Aucune règle à retirer ; vérifiez aussi que votre routeur/pare-feu cloud n'expose pas le 22." "UFW no está activo. No hay reglas que quitar; comprueba también que tu router/cortafuegos cloud no expone el 22."

_msg s_all_title "Aplicar tudo (guiado)" "Apply everything (guided)" \
  "Tout appliquer (guidé)" "Aplicar todo (guiado)"
_msg s_all_text "Vou executar os passos por ordem, a pedir confirmação em cada um:\n\n  1. Backup\n  2. Porta %s\n  3. Sem root\n  4. Só chave\n  5. Validar + firewall\n  6. Verificar\n  7. Fechar a 22 (só se confirmares)\n\nNo fim mostro um resumo e o que falta fazer à mão." \
  "I will run the steps in order, asking for confirmation on each:\n\n  1. Backup\n  2. Port %s\n  3. No root\n  4. Key only\n  5. Validate + firewall\n  6. Verify\n  7. Close 22 (only if you confirm)\n\nAt the end I show a summary and what is left to do by hand." \
  "Je vais exécuter les étapes dans l'ordre, en demandant confirmation à chacune :\n\n  1. Sauvegarde\n  2. Port %s\n  3. Sans root\n  4. Clé uniquement\n  5. Validation + pare-feu\n  6. Vérification\n  7. Fermer le 22 (seulement si vous confirmez)\n\nÀ la fin, j'affiche un résumé et ce qu'il reste à faire à la main." "Voy a ejecutar los pasos en orden, pidiendo confirmación en cada uno:\n\n  1. Copia\n  2. Puerto %s\n  3. Sin root\n  4. Solo clave\n  5. Validar + cortafuegos\n  6. Verificar\n  7. Cerrar el 22 (solo si confirmas)\n\nAl final muestro un resumen y lo que queda por hacer a mano."
_msg s_all_done "Sequência concluída.\n\nFalta a parte que só tu podes fazer:\n  • Testar uma sessão nova: ssh -p %s %s@<servidor>\n  • Se funcionar, fechar a 22 (Passo 7)\n  • Ativar os extras que quiseres (menu → Extras)" \
  "Sequence finished.\n\nThe part only you can do:\n  • Test a new session: ssh -p %s %s@<server>\n  • If it works, close port 22 (Step 7)\n  • Enable the extras you want (menu → Extras)" \
  "Séquence terminée.\n\nLa partie que vous seul pouvez faire :\n  • Testez une nouvelle session : ssh -p %s %s@<serveur>\n  • Si elle fonctionne, fermez le port 22 (Étape 7)\n  • Activez les extras souhaités (menu → Extras)" "Secuencia terminada.\n\nLa parte que solo puedes hacer tú:\n  • Prueba una sesión nueva: ssh -p %s %s@<servidor>\n  • Si funciona, cierra el puerto 22 (Paso 7)\n  • Activa los extras que quieras (menú → Extras)"

_msg confirm_t "Confirmar" "Confirm" \
  "Confirmer" "Confirmar"
_msg confirm_apply "Aplicar esta alteração agora?" "Apply this change now?" \
  "Appliquer ce changement maintenant ?" "¿Aplicar este cambio ahora?"
_msg conflict_t "Ficheiros que se sobrepõem" "Overlapping files" \
  "Fichiers en conflit" "Ficheros en conflicto"
_msg conflict_text "Encontrei opções em ficheiros que são lidos ANTES do 99-hardening.conf (o primeiro valor ganha):\n\n%s\n\nSem os anular, as minhas opções seriam ignoradas. Posso comentar essas linhas (com backup de cada ficheiro)." \
  "I found options in files read BEFORE 99-hardening.conf (the first value wins):\n\n%s\n\nWithout neutralising them my options would be ignored. I can comment those lines out (backing up each file)." \
  "J'ai trouvé des options dans des fichiers lus AVANT 99-hardening.conf (la première valeur gagne) :\n\n%s\n\nSans les neutraliser, mes options seraient ignorées. Je peux commenter ces lignes (en sauvegardant chaque fichier)." "Encontré opciones en ficheros leídos ANTES de 99-hardening.conf (gana el primer valor):\n\n%s\n\nSin neutralizarlas, mis opciones se ignorarían. Puedo comentar esas líneas (guardando una copia de cada fichero)."
_msg conflict_fixed "%s linha(s) comentada(s)." "%s line(s) commented out." \
  "%s ligne(s) commentée(s)." "%s línea(s) comentada(s)."
_msg conflict_keep "Mantive as linhas como estavam: enquanto o conflito existir, a opção que escrevi não vai ter efeito." \
  "I kept those lines as they were: while the conflict exists the option I wrote will have no effect." \
  "J'ai laissé ces lignes telles quelles : tant que le conflit existe, l'option écrite n'aura aucun effet." "Dejé esas líneas como estaban: mientras exista el conflicto, la opción que escribí no tendrá efecto."

_msg e_title "Extras recomendados" "Recommended extras" \
  "Extras recommandés" "Extras recomendados"
_msg e_text "Todos opcionais. Cada um explica o que faz antes de aplicar." \
  "All optional. Each one explains what it does before applying." \
  "Tous facultatifs. Chacun explique ce qu'il fait avant d'appliquer." "Todos opcionales. Cada uno explica qué hace antes de aplicar."
_msg e_ufw "Firewall: negar tudo o que entra" "Firewall: deny all incoming" \
  "Pare-feu : bloquer l'entrant" "Cortafuegos: bloquear la entrada"
_msg e_ufw_d "UFW ou firewalld, conforme a distro: só a porta SSH fica aberta" "UFW or firewalld, according to the distro: only the SSH port stays open" \
  "UFW ou firewalld selon la distribution : seul le port SSH reste ouvert" "UFW o firewalld según la distro: solo queda abierto el puerto SSH"
_msg e_selinux "SELinux: etiquetar a porta SSH" "SELinux: label the SSH port" \
  "SELinux : étiqueter le port SSH" "SELinux: etiquetar el puerto SSH"
_msg e_selinux_d "Só aparece na família RHEL; com Enforcing é obrigatório para mudar de porta" "RHEL family only; with Enforcing it is required to change the port" \
  "RHEL uniquement ; obligatoire en Enforcing pour changer de port" "Solo RHEL; en Enforcing es obligatorio para cambiar el puerto"
_msg e_pkg "Atualizações do sistema (update / upgrade / ambas)" "System updates (update / upgrade / both)" \
  "Mises à jour système" "Actualizaciones del sistema"
_msg e_pkg_d "Com registo de versões e reversão por operação" "Records versions and undoes each operation" \
  "Enregistre les versions, annulable" "Registra versiones, reversible"
_msg e_fail2ban "Instalar fail2ban (jail sshd)" "Install fail2ban (sshd jail)" \
  "Installer fail2ban (jail sshd)" "Instalar fail2ban (jail sshd)"
_msg e_fail2ban_d "Bane IPs com tentativas falhadas repetidas" "Bans IPs with repeated failed attempts" \
  "Bannit les IP aux tentatives échouées répétées" "Bloquea IP con intentos fallidos repetidos"
_msg e_updates "Atualizações de segurança automáticas" "Automatic security updates" \
  "Mises à jour de sécurité automatiques" "Actualizaciones de seguridad automáticas"
_msg e_updates_d "unattended-upgrades (Debian) ou dnf-automatic/yum-cron (RHEL)" "unattended-upgrades (Debian) or dnf-automatic/yum-cron (RHEL)" \
  "unattended-upgrades (Debian) ou dnf-automatic/yum-cron (RHEL)" "unattended-upgrades (Debian) o dnf-automatic/yum-cron (RHEL)"
_msg e_tuning "Afinação do sshd" "sshd tuning" \
  "Réglages sshd" "Ajustes de sshd"
_msg e_tuning_d "MaxAuthTries 3, LoginGraceTime 30, X11 off..." "MaxAuthTries 3, LoginGraceTime 30, X11 off..." \
  "MaxAuthTries 3, LoginGraceTime 30, sans X11" "MaxAuthTries 3, LoginGraceTime 30, sin X11"
_msg e_allow "AllowUsers (lista de quem pode entrar)" "AllowUsers (who may log in)" \
  "AllowUsers (qui peut se connecter)" "AllowUsers (quién puede entrar)"
_msg e_allow_d "Fecha o SSH a todos os outros utilizadores" "Closes SSH to every other user" \
  "Ferme SSH à tous les autres utilisateurs" "Cierra SSH a todos los demás usuarios"
_msg e_back "Voltar ao menu" "Back to the menu" \
  "Retour au menu" "Volver al menú"

_msg fw_title "Firewall e SELinux" "Firewall and SELinux" \
  "Pare-feu et SELinux" "Cortafuegos y SELinux"
_msg ufw_title "Firewall" "Firewall" \
  "Pare-feu" "Cortafuegos"
_msg ufw_what "Vou configurar o %s:\n\n  negar todo o tráfego que entra\n  permitir o que sai\n  abrir %s/tcp   (a porta SSH atual)\n\nA porta SSH é aberta ANTES de ativar a firewall, para não perderes o acesso. Se a firewall já estiver ativa, nada é cortado." \
  "I will configure %s:\n\n  deny all incoming traffic\n  allow outgoing\n  open %s/tcp   (the current SSH port)\n\nThe SSH port is opened BEFORE enabling the firewall, so you keep access. If the firewall is already active nothing is cut." \
  "Je vais configurer %s :\n\n  refuser tout le trafic entrant\n  autoriser le sortant\n  ouvrir %s/tcp   (le port SSH actuel)\n\nLe port SSH est ouvert AVANT d'activer le pare-feu, pour que vous gardiez l'accès. Si le pare-feu est déjà actif, rien n'est coupé." "Voy a configurar %s:\n\n  denegar todo el tráfico entrante\n  permitir el saliente\n  abrir %s/tcp   (el puerto SSH actual)\n\nEl puerto SSH se abre ANTES de activar el cortafuegos, para que no pierdas el acceso. Si ya está activo, no se corta nada."
_msg ufw_enable_q "Ativar agora a firewall? (recomendado)" "Enable the firewall now? (recommended)" \
  "Activer le pare-feu maintenant ? (recommandé)" "¿Activar el cortafuegos ahora? (recomendado)"
_msg ufw_done "%s ativo. Entradas: só a %s/tcp e o que abrires." "%s active. Incoming: only %s/tcp and what you open." \
  "%s actif. Entrant : seulement %s/tcp et ce que vous ouvrez." "%s activo. Entrante: solo %s/tcp y lo que abras."
_msg ufw_missing "O UFW não está instalado. Instala com:  sudo apt install ufw" "UFW is not installed. Install with:  sudo apt install ufw" \
  "UFW n'est pas installé. Installez avec :  sudo apt install ufw" "UFW no está instalado. Instálalo con:  sudo apt install ufw"
_msg fwd_missing "O firewalld não está instalado. Instala com:  sudo dnf install firewalld" "firewalld is not installed. Install with:  sudo dnf install firewalld" \
  "firewalld n'est pas installé. Installez avec :  sudo dnf install firewalld" "firewalld no está instalado. Instálalo con:  sudo dnf install firewalld"
_msg fw_none "Não encontrei UFW nem firewalld. Podes instalar um pelo gestor de pacotes e voltar aqui." \
  "I found neither UFW nor firewalld. Install one with your package manager and come back." \
  "Je n'ai trouvé ni UFW ni firewalld. Installez-en un avec votre gestionnaire de paquets et revenez." "No encontré ni UFW ni firewalld. Instala uno con tu gestor de paquetes y vuelve."
_msg ufw_other_rules "Atenção: se usas Docker, o Docker abre portas fora da firewall. Confirma com 'ss -tulpn'." \
  "Warning: if you use Docker, Docker opens ports outside the firewall. Check with 'ss -tulpn'." \
  "Attention : avec Docker, Docker ouvre des ports hors du pare-feu. Vérifiez avec 'ss -tulpn'." "Aviso: si usas Docker, Docker abre puertos fuera del cortafuegos. Compruébalo con 'ss -tulpn'."

_msg fw_note_ufw_limit "UFW: limit %s/tcp (6 ligações/30 s)" "UFW: limit %s/tcp (6 connections/30s)" \
  "UFW : limite %s/tcp (6 connexions/30s)" "UFW: limitar %s/tcp (6 conexiones/30s)"
_msg fw_note_ufw_allow "UFW: allow %s/tcp" "UFW: allow %s/tcp" \
  "UFW : autoriser %s/tcp" "UFW: permitir %s/tcp"
_msg fw_note_fwd "firewalld: limite de 6 ligações/min em %s/tcp" "firewalld: 6 connections/min limit on %s/tcp" \
  "firewalld : limite de 6 connexions/min sur %s/tcp" "firewalld: límite de 6 conexiones/min en %s/tcp"
_msg fw_note_fwd_allow "firewalld: allow %s/tcp (o limite não foi aceite)" "firewalld: allow %s/tcp (the limit was not accepted)" \
  "firewalld : autoriser %s/tcp (la limite n'a pas été acceptée)" "firewalld: permitir %s/tcp (no se aceptó el límite)"

_msg selinux_block "SELinux está em Enforcing e a porta %s não ficou etiquetada como ssh_port_t. Abortei ANTES de escrever o Port — o SSH continua como estava.\n\nEtiqueta à mão:\n  sudo semanage port -a -t ssh_port_t -p tcp %s\n(se a porta já existir noutro tipo, usa -m em vez de -a)" \
  "SELinux is Enforcing and port %s could not be labelled ssh_port_t. I stopped BEFORE writing Port — SSH is unchanged.\n\nLabel it by hand:\n  sudo semanage port -a -t ssh_port_t -p tcp %s\n(if the port already exists under another type, use -m instead of -a)" \
  "SELinux est en Enforcing et le port %s n'a pas pu être étiqueté ssh_port_t. Je me suis arrêté AVANT d'écrire Port — SSH est inchangé.\n\nÉtiquetez à la main :\n  sudo semanage port -a -t ssh_port_t -p tcp %s\n(si le port existe déjà sous un autre type, utilisez -m au lieu de -a)" "SELinux está en Enforcing y el puerto %s no se pudo etiquetar ssh_port_t. Paré ANTES de escribir Port — SSH queda igual.\n\nEtiquétalo a mano:\n  sudo semanage port -a -t ssh_port_t -p tcp %s\n(si el puerto ya existe con otro tipo, usa -m en vez de -a)"
_msg selinux_warn "Não consegui etiquetar a porta %s como ssh_port_t (SELinux %s).\nVou continuar, mas se o SSH não arrancar é provavelmente isto.\n\nEtiqueta à mão: sudo semanage port -a -t ssh_port_t -p tcp %s" \
  "Could not label port %s as ssh_port_t (SELinux %s).\nI will continue, but if SSH fails to start this is likely why.\n\nLabel it by hand: sudo semanage port -a -t ssh_port_t -p tcp %s" \
  "Impossible d'étiqueter le port %s comme ssh_port_t (SELinux %s).\nJe continue, mais si SSH ne démarre pas, c'est probablement la cause.\n\nÉtiquetez à la main : sudo semanage port -a -t ssh_port_t -p tcp %s" "No se pudo etiquetar el puerto %s como ssh_port_t (SELinux %s).\nSigo, pero si SSH no arranca es probablemente por esto.\n\nEtiquétalo a mano: sudo semanage port -a -t ssh_port_t -p tcp %s"
_msg selinux_what "Estado do SELinux: %s.\n\nVou etiquetar %s/tcp como ssh_port_t, para o sshd poder usar esta porta mesmo em Enforcing.\n\nComando: semanage port -a -t ssh_port_t -p tcp %s" \
  "SELinux state: %s.\n\nI will label %s/tcp as ssh_port_t so sshd may use this port even in Enforcing.\n\nCommand: semanage port -a -t ssh_port_t -p tcp %s" \
  "État SELinux : %s.\n\nJe vais étiqueter %s/tcp comme ssh_port_t pour que sshd puisse utiliser ce port même en Enforcing.\n\nCommande : semanage port -a -t ssh_port_t -p tcp %s" "Estado de SELinux: %s.\n\nVoy a etiquetar %s/tcp como ssh_port_t para que sshd pueda usar este puerto incluso en Enforcing.\n\nComando: semanage port -a -t ssh_port_t -p tcp %s"
_msg selinux_done "Porta %s etiquetada como ssh_port_t." "Port %s labelled ssh_port_t." \
  "Port %s étiqueté ssh_port_t." "Puerto %s etiquetado ssh_port_t."
_msg selinux_fail "Não consegui etiquetar a porta %s. Instala policycoreutils-python-utils e tenta de novo.\nLog: %s" \
  "Could not label port %s. Install policycoreutils-python-utils and try again.\nLog: %s" \
  "Impossible d'étiqueter le port %s. Installez policycoreutils-python-utils et réessayez.\nJournal : %s" "No se pudo etiquetar el puerto %s. Instala policycoreutils-python-utils y reinténtalo.\nRegistro: %s"
_msg selinux_absent "SELinux não está ativo nesta máquina (estado %s). Não há etiquetas para tratar." \
  "SELinux is not active on this machine (state %s). No labels to handle." \
  "SELinux n'est pas actif sur cette machine (état %s). Aucune étiquette à gérer." "SELinux no está activo en esta máquina (estado %s). No hay etiquetas que gestionar."

_msg m_upd "Atualizações" "Updates" \
  "Mises à jour" "Actualizaciones"
_msg m_upd_d "update, upgrade, ambas, verificar e reverter" "update, upgrade, both, check and undo" \
  "update, upgrade, les deux, vérifier et annuler" "update, upgrade, ambas, comprobar y deshacer"
_msg pk_title "Atualizações do sistema" "System updates" \
  "Mises à jour système" "Actualizaciones del sistema"
_msg pk_act_both "ambas" "both" \
  "les deux" "ambas"
_msg pk_label "Gestor de pacotes: %s\nDistro: %s %s\n\n'update' só atualiza o índice; 'upgrade' instala; cada operação pode ser revertida." \
  "Package manager: %s\nDistro: %s %s\n\n'update' only refreshes the index; 'upgrade' installs; each operation can be reverted." \
  "Gestionnaire de paquets : %s\nDistribution : %s %s\n\n'update' ne rafraîchit que l'index ; 'upgrade' installe ; chaque opération peut être annulée." "Gestor de paquetes: %s\nDistro: %s %s\n\n'update' solo refresca el índice; 'upgrade' instala; cada operación se puede deshacer."
_msg pk_nopkg "Não encontrei apt, dnf nem yum. Instala um gestor de pacotes compatível." \
  "I found neither apt, dnf nor yum. Install a supported package manager." \
  "Je n'ai trouvé ni apt, ni dnf, ni yum. Installez un gestionnaire de paquets pris en charge." "No encontré ni apt, ni dnf, ni yum. Instala un gestor de paquetes soportado."
_msg pk_what_update "Vou atualizar apenas o índice de pacotes (apt-get update / dnf makecache).\n\nNão instala nem altera nenhum pacote — por isso não há nada para reverter nesta opção." \
  "I will refresh the package index only (apt-get update / dnf makecache).\n\nIt installs and changes nothing — so there is nothing to undo for this option." \
  "Je vais rafraîchir uniquement l'index des paquets (apt-get update / dnf makecache).\n\nCela n'installe et ne change rien — il n'y a donc rien à annuler pour cette option." "Voy a refrescar solo el índice de paquetes (apt-get update / dnf makecache).\n\nNo instala ni cambia nada — así que no hay nada que deshacer con esta opción."
_msg pk_what_upgrade "Vou instalar as atualizações disponíveis (apt-get upgrade / dnf upgrade).\n\nAntes disso guardo a lista de versões instaladas, para poder reverter os pacotes que mudarem. Não remove pacotes nem instala kernels novos no Debian (apt-get upgrade não faz upgrade completo)." \
  "I will install the available updates (apt-get upgrade / dnf upgrade).\n\nFirst I record the installed versions so the changed packages can be reverted. It removes nothing, and on Debian apt-get upgrade does not do a full dist-upgrade." \
  "Je vais installer les mises à jour disponibles (apt-get upgrade / dnf upgrade).\n\nJ'enregistre d'abord les versions installées pour pouvoir annuler les paquets modifiés. Cela ne supprime rien, et sur Debian apt-get upgrade ne fait pas de dist-upgrade complet." "Voy a instalar las actualizaciones disponibles (apt-get upgrade / dnf upgrade).\n\nPrimero registro las versiones instaladas para poder deshacer los paquetes cambiados. No elimina nada, y en Debian apt-get upgrade no hace un dist-upgrade completo."
_msg pk_what_both "Vou atualizar o índice e depois instalar as atualizações disponíveis (update + upgrade).\n\nGuardo as versões antes de começar, para poder reverter os pacotes que mudarem." \
  "I will refresh the index and then install the available updates (update + upgrade).\n\nI record the versions first so the changed packages can be reverted." \
  "Je vais rafraîchir l'index puis installer les mises à jour disponibles (update + upgrade).\n\nJ'enregistre d'abord les versions pour pouvoir annuler les paquets modifiés." "Voy a refrescar el índice y luego instalar las actualizaciones disponibles (update + upgrade).\n\nRegistro antes las versiones para poder deshacer los paquetes cambiados."
_msg pk_done "Operação '%s' concluída.\n\nPacotes alterados: %s\nRegisto: %s\n\nPara reverter: menu → Atualizações → 'Reverter uma operação'." \
  "Operation '%s' finished.\n\nPackages changed: %s\nRecord: %s\n\nTo revert: menu → Updates → 'Undo an operation'." \
  "Opération '%s' terminée.\n\nPaquets modifiés : %s\nEnregistrement : %s\n\nPour annuler : menu → Mises à jour → 'Annuler une opération'." "Operación '%s' terminada.\n\nPaquetes cambiados: %s\nRegistro: %s\n\nPara deshacer: menú → Actualizaciones → 'Deshacer una operación'."
_msg pk_fail "A operação terminou com erro (código %s).\n\nLog: %s\n\nO que já tiver sido instalado pode reverter-se em 'Reverter uma operação'." \
  "The operation failed (exit code %s).\n\nLog: %s\n\nAnything already installed can be reverted under 'Undo an operation'." \
  "L'opération a échoué (code de sortie %s).\n\nJournal : %s\n\nCe qui a déjà été installé peut être annulé dans 'Annuler une opération'." "La operación falló (código de salida %s).\n\nRegistro: %s\n\nLo ya instalado se puede deshacer en 'Deshacer una operación'."
_msg pk_update "update — atualizar só o índice" "update — refresh the index only" \
  "update — rafraîchir l'index" "update — refrescar el índice"
_msg pk_update_d "Não instala nada; não há nada para reverter" "Installs nothing; nothing to undo" \
  "N'installe rien ; rien à annuler" "No instala nada; nada que deshacer"
_msg pk_upgrade "upgrade — instalar atualizações" "upgrade — install updates" \
  "upgrade — installer les mises à jour" "upgrade — instalar actualizaciones"
_msg pk_upgrade_d "Guarda versões antes e permite reverter" "Records versions first and can be reverted" \
  "Enregistre les versions et peut être annulé" "Registra las versiones y se puede deshacer"
_msg pk_both "ambas — índice e atualizações" "both — index and updates" \
  "les deux — index et mises à jour" "ambas — índice y actualizaciones"
_msg pk_both_d "update seguido de upgrade" "update followed by upgrade" \
  "update suivi de upgrade" "update seguido de upgrade"
_msg pk_check "Ver se há atualizações" "Check for updates" \
  "Vérifier les mises à jour" "Comprobar actualizaciones"
_msg pk_check_d "Só consulta, não altera nada" "Read-only check" \
  "Vérification en lecture seule" "Comprobación de solo lectura"
_msg pk_undo "Reverter uma operação" "Undo an operation" \
  "Annuler une opération" "Deshacer una operación"
_msg pk_undo_d "Escolhe qual das operações registadas desfazer" "Choose which recorded operation to undo" \
  "Choisir quelle opération enregistrée annuler" "Elegir qué operación registrada deshacer"
_msg pk_undo_none "Ainda não há operações de pacotes registadas." "No package operations recorded yet." \
  "Aucune opération de paquets enregistrée." "Aún no hay operaciones registradas."
_msg pk_undo_text "Escolhe a operação a reverter. 'update' não alterou pacotes; 'upgrade' reverte às versões anteriores." \
  "Choose the operation to revert. 'update' changed no packages; 'upgrade' goes back to the previous versions." \
  "Choisissez l'opération à annuler. 'update' n'a changé aucun paquet ; 'upgrade' revient aux versions précédentes." "Elige la operación a deshacer. 'update' no cambió paquetes; 'upgrade' vuelve a las versiones anteriores."
_msg pk_undo_item "%s pacote(s)" "%s package(s)" \
  "%s paquet(s)" "%s paquete(s)"
_msg pk_undo_what "Vou reverter a operação registada em:\n\n%s\n\nUso 'apt-get install --allow-downgrades pkg=versão' ou 'dnf history undo'. Se já não for possível (pacote removido do repositório), o log diz o que falhou." \
  "I will revert the operation recorded in:\n\n%s\n\nUsing 'apt-get install --allow-downgrades pkg=version' or 'dnf history undo'. If it is no longer possible (package gone from the repo) the log says what failed." \
  "Je vais annuler l'opération enregistrée dans :\n\n%s\n\nAvec 'apt-get install --allow-downgrades pkg=version' ou 'dnf history undo'. Si ce n'est plus possible (paquet disparu du dépôt), le journal dit ce qui a échoué." "Voy a deshacer la operación registrada en:\n\n%s\n\nCon 'apt-get install --allow-downgrades pkg=version' o 'dnf history undo'. Si ya no es posible (el paquete desapareció del repositorio), el registro dice qué falló."
_msg pk_undo_done "Operação revertida. Vê o log para os detalhes." "Operation reverted. See the log for details." \
  "Opération annulée. Voir le journal pour les détails." "Operación deshecha. Ver el registro para más detalles."
_msg pk_undo_fail "Não consegui reverter tudo. Vê o log: %s" "Could not revert everything. See the log: %s" \
  "Impossible de tout annuler. Voir le journal : %s" "No se pudo deshacer todo. Ver el registro: %s"
_msg pk_uptodate "Não há atualizações disponíveis." "No updates available." \
  "Aucune mise à jour disponible." "No hay actualizaciones disponibles."
_msg pk_avail "Há atualizações disponíveis. Usa 'upgrade' ou 'ambas' para as instalar." \
  "Updates are available. Use 'upgrade' or 'both' to install them." \
  "Des mises à jour sont disponibles. Installez-les avec 'upgrade' ou 'les deux'." "Hay actualizaciones disponibles. Instálalas con 'upgrade' o 'ambas'."
_msg pk_check_sim "Simulação: não consulto o índice real. A opção 'upgrade' mostraria aqui se há pacotes a atualizar." \
  "Simulation: I do not query the real index. The 'upgrade' option would show here whether packages need updating." \
  "Simulation : je n'interroge pas le vrai index. L'option 'upgrade' indiquerait ici si des paquets doivent être mis à jour." "Simulación: no consulto el índice real. La opción 'upgrade' mostraría aquí si hay paquetes por actualizar."

_msg f2b_title "fail2ban" "fail2ban" \
  "fail2ban" "fail2ban"
_msg f2b_what "O fail2ban lê os logs do SSH e bane temporariamente IPs que falham muitas vezes.\n\nVou instalar (apt), criar /etc/fail2ban/jail.d/sshd.local com:\n\n  port = %s, maxretry = 5, bantime = 1h\n\ne reiniciar o serviço." \
  "fail2ban reads SSH logs and temporarily bans IPs that fail many times.\n\nI will install it (apt), create /etc/fail2ban/jail.d/sshd.local with:\n\n  port = %s, maxretry = 5, bantime = 1h\n\nand restart the service." \
  "fail2ban lit les journaux SSH et bannit temporairement les IP qui échouent plusieurs fois.\n\nJe vais l'installer (apt), créer /etc/fail2ban/jail.d/sshd.local avec :\n\n  port = %s, maxretry = 5, bantime = 1h\n\net redémarrer le service." "fail2ban lee los registros de SSH y bloquea temporalmente las IP que fallan muchas veces.\n\nVoy a instalarlo (apt), crear /etc/fail2ban/jail.d/sshd.local con:\n\n  port = %s, maxretry = 5, bantime = 1h\n\ny reiniciar el servicio."
_msg f2b_done "fail2ban ativo na porta %s.\nVer bans:  sudo fail2ban-client status sshd" \
  "fail2ban active on port %s.\nSee bans:  sudo fail2ban-client status sshd" \
  "fail2ban actif sur le port %s.\nVoir les bannissements :  sudo fail2ban-client status sshd" "fail2ban activo en el puerto %s.\nVer bloqueos:  sudo fail2ban-client status sshd"
_msg f2b_fail "Não consegui instalar/ativar o fail2ban. Vê:  systemctl status fail2ban" \
  "Could not install/enable fail2ban. Check:  systemctl status fail2ban" \
  "Impossible d'installer/activer fail2ban. Vérifiez :  systemctl status fail2ban" "No se pudo instalar/activar fail2ban. Comprueba:  systemctl status fail2ban"

_msg up_title "Atualizações automáticas" "Automatic updates" \
  "Mises à jour automatiques" "Actualizaciones automáticas"
_msg up_what "Vou instalar o unattended-upgrades e ativar a instalação automática de atualizações de segurança.\n\nNão reinicia o servidor sozinho; só instala correções." \
  "I will install unattended-upgrades and enable automatic security updates.\n\nIt does not reboot on its own; it only installs fixes." \
  "Je vais installer unattended-upgrades et activer les mises à jour de sécurité automatiques.\n\nIl ne redémarre pas tout seul ; il installe seulement les correctifs." "Voy a instalar unattended-upgrades y activar las actualizaciones de seguridad automáticas.\n\nNo reinicia por su cuenta; solo instala los parches."
_msg up_done "Atualizações de segurança automáticas ativas." "Automatic security updates enabled." \
  "Mises à jour de sécurité automatiques activées." "Actualizaciones de seguridad automáticas activadas."
_msg up_what_rhel "Vou instalar e ativar o %s nesta distro da família RHEL.\n\nEle aplica as atualizações sozinho (apply_updates = yes) e não reinicia o servidor.\n\nNo dnf é um timer (dnf-automatic.timer); no yum é um serviço (yum-cron)." \
  "I will install and enable %s on this RHEL-family distro.\n\nIt applies updates on its own (apply_updates = yes) and does not reboot the server.\n\nOn dnf it is a timer (dnf-automatic.timer); on yum it is a service (yum-cron)." \
  "Je vais installer et activer %s sur cette distribution de la famille RHEL.\n\nIl applique les mises à jour de lui-même (apply_updates = yes) et ne redémarre pas le serveur.\n\nSur dnf c'est un timer (dnf-automatic.timer) ; sur yum c'est un service (yum-cron)." "Voy a instalar y activar %s en esta distro de la familia RHEL.\n\nAplica las actualizaciones por su cuenta (apply_updates = yes) y no reinicia el servidor.\n\nEn dnf es un timer (dnf-automatic.timer); en yum es un servicio (yum-cron)."
_msg up_done_rhel "%s ativo. Vê o log em /var/log/dnf-automatic.log ou /var/log/yum.log." \
  "%s active. See /var/log/dnf-automatic.log or /var/log/yum.log." \
  "%s actif. Voir /var/log/dnf-automatic.log ou /var/log/yum.log." "%s activo. Ver /var/log/dnf-automatic.log o /var/log/yum.log."
_msg up_fail "Não consegui ativar as atualizações automáticas. Vê:  systemctl status dnf-automatic.timer  (ou yum-cron)" \
  "Could not enable automatic updates. Check:  systemctl status dnf-automatic.timer  (or yum-cron)" \
  "Impossible d'activer les mises à jour automatiques. Vérifiez :  systemctl status dnf-automatic.timer  (ou yum-cron)" "No se pudieron activar las actualizaciones automáticas. Comprueba:  systemctl status dnf-automatic.timer  (o yum-cron)"

_msg tune_title "Afinação do sshd" "sshd tuning" \
  "Réglages sshd" "Ajustes de sshd"
_msg tune_what "Vou acrescentar ao 99-hardening.conf:\n\n  MaxAuthTries 3            (3 tentativas por ligação)\n  LoginGraceTime 30         (30 s para autenticar)\n  X11Forwarding no          (sem gráficos por SSH)\n  ClientAliveInterval 300   (deteta ligações mortas)\n  ClientAliveCountMax 2" \
  "I will add to 99-hardening.conf:\n\n  MaxAuthTries 3            (3 attempts per connection)\n  LoginGraceTime 30         (30s to authenticate)\n  X11Forwarding no          (no X11 over SSH)\n  ClientAliveInterval 300   (drops dead connections)\n  ClientAliveCountMax 2" \
  "Je vais ajouter à 99-hardening.conf :\n\n  MaxAuthTries 3            (3 tentatives par connexion)\n  LoginGraceTime 30         (30 s pour s'authentifier)\n  X11Forwarding no          (pas de X11 via SSH)\n  ClientAliveInterval 300   (coupe les connexions mortes)\n  ClientAliveCountMax 2" "Voy a añadir a 99-hardening.conf:\n\n  MaxAuthTries 3            (3 intentos por conexión)\n  LoginGraceTime 30         (30 s para autenticarse)\n  X11Forwarding no          (sin X11 por SSH)\n  ClientAliveInterval 300   (corta conexiones muertas)\n  ClientAliveCountMax 2"
_msg tune_done "Afinação aplicada e validada." "Tuning applied and validated." \
  "Réglages appliqués et validés." "Ajustes aplicados y validados."

_msg allow_title "AllowUsers" "AllowUsers" \
  "AllowUsers" "AllowUsers"
_msg allow_what "Ao definir AllowUsers, só os nomes listados conseguem entrar por SSH. Todos os outros são recusados, mesmo com chave válida.\n\nEscreve os utilizadores separados por espaços.\nUtilizador(es) atual(is): %s" \
  "With AllowUsers only the listed names can log in over SSH. Everyone else is refused, even with a valid key.\n\nType the users separated by spaces.\nCurrent user(s): %s" \
  "Avec AllowUsers, seuls les noms listés peuvent se connecter en SSH. Tous les autres sont refusés, même avec une clé valide.\n\nTapez les utilisateurs séparés par des espaces.\nUtilisateur(s) actuel(s) : %s" "Con AllowUsers solo pueden entrar por SSH los nombres listados. Todos los demás son rechazados, incluso con una clave válida.\n\nEscribe los usuarios separados por espacios.\nUsuario(s) actual(es): %s"
_msg allow_bad "Utilizador(es) inexistente(s): %s\nNada foi alterado." "Unknown user(s): %s\nNothing was changed." \
  "Utilisateur(s) inconnu(s) : %s\nRien n'a été modifié." "Usuario(s) desconocido(s): %s\nNo se cambió nada."
_msg allow_done "AllowUsers = %s\nConfirma numa sessão nova antes de fechar esta." "AllowUsers = %s\nConfirm in a new session before closing this one." \
  "AllowUsers = %s\nConfirmez dans une nouvelle session avant de fermer celle-ci." "AllowUsers = %s\nConfírmalo en una sesión nueva antes de cerrar esta."

_msg undo_title "Desfazer" "Undo" \
  "Annuler" "Deshacer"
_msg undo_what "Vou repor a configuração original:\n\n  • restaurar o sshd_config do último backup\n  • remover o 99-hardening.conf\n  • remover o override do ssh.socket (se existir)\n  • validar e reiniciar\n\nO fail2ban e a firewall não são desinstalados nem desativados (remove-os com o gestor de pacotes da distro). As atualizações de pacotes revertem-se no menu Atualizações." \
  "I will restore the original configuration:\n\n  • restore sshd_config from the last backup\n  • remove 99-hardening.conf\n  • remove the ssh.socket override (if any)\n  • validate and restart\n\nfail2ban and the firewall are not uninstalled or disabled (remove them with the distro package manager). Package updates are reverted under the Updates menu." \
  "Je vais restaurer la configuration d'origine :\n\n  • restaurer sshd_config depuis la dernière sauvegarde\n  • supprimer 99-hardening.conf\n  • supprimer l'override ssh.socket (s'il existe)\n  • valider et redémarrer\n\nfail2ban et le pare-feu ne sont pas désinstallés ni désactivés (retirez-les avec le gestionnaire de paquets de la distribution). Les mises à jour de paquets s'annulent dans le menu Mises à jour." "Voy a restaurar la configuración original:\n\n  • restaurar sshd_config desde la última copia\n  • eliminar 99-hardening.conf\n  • eliminar el override de ssh.socket (si existe)\n  • validar y reiniciar\n\nfail2ban y el cortafuegos no se desinstalan ni se desactivan (quítalos con el gestor de paquetes de la distro). Las actualizaciones de paquetes se deshacen en el menú Actualizaciones."
_msg undo_none "Não encontrei backups em %s. Nada a repor." "No backups found in %s. Nothing to restore." \
  "Aucune sauvegarde trouvée dans %s. Rien à restaurer." "No hay copias en %s. Nada que restaurar."
_msg undo_done "Configuração original reposta.\nBackup usado: %s" "Original configuration restored.\nBackup used: %s" \
  "Configuration d'origine restaurée.\nSauvegarde utilisée : %s" "Configuración original restaurada.\nCopia usada: %s"
_msg undo_fail "O sshd -t falhou depois de repor o backup:\n\n%s\n\nVê o log: %s" "sshd -t failed after restoring the backup:\n\n%s\n\nSee the log: %s" \
  "sshd -t a échoué après la restauration de la sauvegarde :\n\n%s\n\nVoir le journal : %s" "sshd -t falló tras restaurar la copia:\n\n%s\n\nVer el registro: %s"
_msg undo_prev "O estado anterior a este desfazer ficou guardado em:\n%s" \
  "The state before this undo was saved in:\n%s" \
  "L'état avant cette annulation a été enregistré dans :\n%s" "El estado anterior a este deshacer se guardó en:\n%s"

_msg st_title "SSHield %s — Estado do SSH" "SSHield %s — SSH status" \
  "SSHield %s — État SSH" "SSHield %s — Estado de SSH"
_msg st_summary "%s verificações: %s OK, %s em falta, %s avisos." "%s checks: %s OK, %s missing, %s warnings." \
  "%s contrôles : %s OK, %s en échec, %s avertissements." "%s comprobaciones: %s OK, %s en fallo, %s avisos."
_msg st_summary_partial "%s verificações: %s OK, %s em falta, %s avisos — sem root não dá para concluir (código 3)." \
  "%s checks: %s OK, %s missing, %s warnings — cannot conclude without root (exit code 3)." \
  "%s contrôles : %s OK, %s en échec, %s avertissements — impossible de conclure sans root (code 3)." "%s comprobaciones: %s OK, %s en fallo, %s avisos — no se puede concluir sin root (código 3)."
_msg st_all_ok "Tudo em ordem. Bom trabalho." "Everything is in order. Good job." \
  "Tout est en ordre. Bon travail." "Todo está en orden. Buen trabajo."
_msg st_fix "Corre 'Aplicar tudo' ou os passos em falta no menu." "Run 'Apply everything' or the missing steps in the menu." \
  "Lancez 'Tout appliquer' ou les étapes manquantes dans le menu." "Ejecuta 'Aplicar todo' o los pasos que faltan en el menú."
_msg st_dropin "Ficheiro 99-hardening.conf" "99-hardening.conf file" \
  "Fichier 99-hardening.conf" "Fichero 99-hardening.conf"
_msg st_port "Porta SSH efetiva é %s" "Effective SSH port is %s" \
  "Port SSH effectif : %s" "Puerto SSH efectivo: %s"
_msg st_port_bad "Porta SSH efetiva é %s (esperado %s)" "Effective SSH port is %s (expected %s)" \
  "Port SSH effectif : %s (attendu %s)" "Puerto SSH efectivo: %s (se esperaba %s)"
_msg st_root "Login de root desativado" "Root login disabled" \
  "Connexion root désactivée" "Login de root desactivado"
_msg st_root_bad "Login de root permitido (%s)" "Root login allowed (%s)" \
  "Connexion root autorisée (%s)" "Login de root permitido (%s)"
_msg st_pass "Passwords desativadas" "Passwords disabled" \
  "Mots de passe désactivés" "Contraseñas desactivadas"
_msg st_pass_bad "Passwords aceites (%s)" "Passwords accepted (%s)" \
  "Mots de passe acceptés (%s)" "Contraseñas aceptadas (%s)"
_msg st_kbd "Autenticação interativa desativada" "Keyboard-interactive disabled" \
  "Keyboard-interactive désactivé" "Keyboard-interactive desactivado"
_msg st_kbd_bad "Autenticação interativa ativa (%s)" "Keyboard-interactive active (%s)" \
  "Keyboard-interactive actif (%s)" "Keyboard-interactive activo (%s)"
_msg st_pubkey "Autenticação por chave ativa" "Public key authentication on" \
  "Authentification par clé publique active" "Autenticación con clave pública activa"
_msg st_pubkey_bad "Autenticação por chave desativada" "Public key authentication off" \
  "Authentification par clé publique inactive" "Autenticación con clave pública desactivada"
_msg st_syntax "Sintaxe do sshd válida" "sshd syntax valid" \
  "Syntaxe sshd valide" "Sintaxis de sshd válida"
_msg st_syntax_bad "Sintaxe do sshd com erros" "sshd syntax errors" \
  "Erreurs de syntaxe sshd" "Errores de sintaxis en sshd"
_msg st_noroot "%s: não verificável sem root" "%s: cannot check without root" \
  "%s : impossible à vérifier sans root" "%s: no se puede comprobar sin root"
_msg st_syntax_noroot "Sintaxe do sshd: não verificável sem root" "sshd syntax: cannot check without root" \
  "Syntaxe sshd : impossible à vérifier sans root" "Sintaxis de sshd: no se puede comprobar sin root"
_msg st_noroot_hint "Corre este comando como root para verificares a configuração completa: sudo %s --status" \
  "Run this command as root for the full check: sudo %s --status" \
  "Lancez cette commande en root pour la vérification complète : sudo %s --status" "Ejecuta este comando como root para la comprobación completa: sudo %s --status"
_msg st_distro "Distro: %s · pacotes: %s · firewall: %s · SELinux: %s" "Distro: %s · packages: %s · firewall: %s · SELinux: %s" \
  "Distribution : %s · paquets : %s · pare-feu : %s · SELinux : %s" "Distro: %s · paquetes: %s · cortafuegos: %s · SELinux: %s"
_msg st_fw "%s ativo, regra para %s" "%s active, rule for %s" \
  "%s actif, règle pour %s" "%s activo, regla para %s"
_msg st_fw_partial "%s ativo mas sem regra para %s" "%s active but no rule for %s" \
  "%s actif mais aucune règle pour %s" "%s activo pero sin regla para %s"
_msg st_fw_off "%s inativo (firewall não protege)" "%s inactive (firewall is not protecting)" \
  "%s inactif (le pare-feu ne protège pas)" "%s inactivo (el cortafuegos no protege)"
_msg st_fw_none "Sem firewall instalado (ufw ou firewalld)" "No firewall installed (ufw or firewalld)" \
  "Aucun pare-feu installé (ufw ou firewalld)" "Ningún cortafuegos instalado (ufw o firewalld)"
_msg st_selinux_enf "SELinux Enforcing: %s etiquetada" "SELinux Enforcing: %s labelled" \
  "SELinux Enforcing : %s étiqueté" "SELinux Enforcing: %s etiquetado"
_msg st_selinux_bad "SELinux Enforcing: porta %s sem etiqueta ssh_port_t" "SELinux Enforcing: port %s not labelled ssh_port_t" \
  "SELinux Enforcing : port %s non étiqueté ssh_port_t" "SELinux Enforcing: puerto %s sin etiquetar ssh_port_t"
_msg st_f2b "fail2ban ativo" "fail2ban active" \
  "fail2ban actif" "fail2ban activo"
_msg st_f2b_bad "fail2ban não ativo" "fail2ban not active" \
  "fail2ban inactif" "fail2ban inactivo"
_msg st_up "Atualizações automáticas ativas" "Automatic updates enabled" \
  "Mises à jour automatiques activées" "Actualizaciones automáticas activadas"
_msg st_up_rhel "Atualizações automáticas ativas (%s)" "Automatic updates enabled (%s)" \
  "Mises à jour automatiques activées (%s)" "Actualizaciones automáticas activadas (%s)"
_msg st_up_bad "Atualizações automáticas em falta" "Automatic updates missing" \
  "Mises à jour automatiques absentes" "Faltan las actualizaciones automáticas"
_msg distro_nopkg "nenhum" "none" \
  "aucun" "ninguno"
_msg distro_nofw "nenhum" "none" \
  "aucun" "ninguno"
_msg st_socket "ssh.socket com override para %s" "ssh.socket overridden to %s" \
  "ssh.socket remplacé par %s" "ssh.socket sobrescrito a %s"
_msg st_socket_bad "ssh.socket ativo sem override (Port seria ignorado)" "ssh.socket active without override (Port would be ignored)" \
  "ssh.socket actif sans override (Port serait ignoré)" "ssh.socket activo sin override (Port se ignoraría)"
_msg st_socket_off "ssh.socket não usado (modo clássico do sshd)" "ssh.socket not used (classic sshd mode)" \
  "ssh.socket non utilisé (mode sshd classique)" "ssh.socket no se usa (modo sshd clásico)"
_msg st_key "Chave SSH de %s presente" "SSH key for %s present" \
  "Clé SSH de %s présente" "Clave SSH de %s presente"
_msg st_key_bad "Sem chave SSH para %s — não desatives passwords" "No SSH key for %s — do not disable passwords" \
  "Aucune clé SSH pour %s — ne désactivez pas les mots de passe" "Sin clave SSH para %s — no desactives las contraseñas"
_msg st_reading "A ler a configuração (pode pedir sudo)..." "Reading the configuration (may require sudo)..." \
  "Lecture de la configuration (peut nécessiter sudo)..." "Leyendo la configuración (puede requerir sudo)..."

# Auditoria de escalada: rótulos e resultados (só leitura)
_msg esc_noroot "Escalada: auditoria parcial (sem root só parte é legível)" \
  "Escalation: partial audit (without root only part is readable)" \
  "Escalade : audit partiel (sans root, seule une partie est lisible)" "Escalada: auditoría parcial (sin root solo se lee una parte)"
_msg esc_sudo_ok "sudo: sem NOPASSWD nem comandos de risco" \
  "sudo: no NOPASSWD or risky commands" \
  "sudo : aucun NOPASSWD ni commande risquée" "sudo: sin NOPASSWD ni comandos de riesgo"
_msg esc_sudo_nopasswd "sudo: %s entrada(s) NOPASSWD (%s)" \
  "sudo: %s NOPASSWD entr(ies) (%s)" \
  "sudo : %s entrée(s) NOPASSWD (%s)" "sudo: %s entrada(s) NOPASSWD (%s)"
_msg esc_sudo_direct "sudo: %s NOPASSWD com shell/ALL (%s)" \
  "sudo: %s NOPASSWD with shell/ALL (%s)" \
  "sudo : %s NOPASSWD avec shell/ALL (%s)" "sudo: %s NOPASSWD con shell/ALL (%s)"
_msg esc_sudo_unread "sudo: sudoers não legível (precisa de root)" \
  "sudo: sudoers not readable (needs root)" \
  "sudo : sudoers illisible (nécessite root)" "sudo: sudoers no legible (requiere root)"
_msg esc_suid_ok "SUID/SGID: %s binários esperados" "SUID/SGID: %s expected binaries" \
  "SUID/SGID : %s binaires attendus" "SUID/SGID: %s binarios esperados"
_msg esc_suid_bad "SUID/SGID abusáveis: %s" "SUID/SGID abusable: %s" \
  "SUID/SGID exploitables : %s" "SUID/SGID abusables: %s"
_msg esc_suid_odd "SUID/SGID sem pacote de origem: %s" "SUID/SGID not owned by a package: %s" \
  "SUID/SGID hors paquet : %s" "SUID/SGID sin paquete: %s"
_msg esc_cron_ok "cron/timers: nada gravável por outros" "cron/timers: nothing writable by others" \
  "cron/timers : rien de modifiable par d'autres" "cron/timers: nada escribible por otros"
_msg esc_cron_bad "cron/timers graváveis por outros: %s" "cron/timers writable by others: %s" \
  "cron/timers modifiables par d'autres : %s" "cron/timers escribibles por otros: %s"
_msg esc_caps_ok "Capabilities: nenhuma perigosa" "Capabilities: none dangerous" \
  "Capabilities : aucune dangereuse" "Capabilities: ninguna peligrosa"
_msg esc_caps_bad "Capabilities perigosas: %s" "Dangerous capabilities: %s" \
  "Capabilities dangereuses : %s" "Capabilities peligrosas: %s"
_msg esc_caps_nogetc "Capabilities: getcap ausente (pacote libcap)" "Capabilities: getcap missing (libcap package)" \
  "Capabilities : getcap absent (paquet libcap)" "Capabilities: falta getcap (paquete libcap)"
_msg esc_sys_ok "Kernel: %s endurecidos" "Kernel: %s hardened" \
  "Noyau : %s durci" "Kernel: %s endurecido"
_msg esc_sys_bad "Kernel: parâmetros fracos (%s)" "Kernel: weak settings (%s)" \
  "Noyau : paramètres faibles (%s)" "Kernel: parámetros débiles (%s)"

# Resumo dos seis vectores de escalada (um por linha, com o estado atual).
_msg v_title "Vectores de escalada" "Key escalation vectors" \
  "Vecteurs d'escalade" "Vectores de escalada"
_msg v_footer "Uma verificação completa precisa de root." \
  "A complete check needs root." \
  "Une vérification complète nécessite root." \
  "Una comprobación completa necesita root."
_msg v_sudo "Configuração de sudo" "Sudo misconfigurations" \
  "Configuration de sudo" "Configuración de sudo"
_msg v_sudo_d "NOPASSWD, comandos de risco" "NOPASSWD, risky commands" \
  "NOPASSWD, commandes risquées" "NOPASSWD, comandos de riesgo"
_msg v_suid "Binários SUID/SGID" "SUID / SGID binaries" \
  "Binaires SUID / SGID" "Binarios SUID / SGID"
_msg v_suid_d "Executáveis abusáveis (ex.: find, bash)" \
  "Abusable executables (e.g. find, bash)" \
  "Exécutables détournables (ex. find, bash)" \
  "Ejecutables abusables (p. ej. find, bash)"
_msg v_cron "Cron e timers" "Cron jobs & timers" "Cron et timers" "Cron y timers"
_msg v_cron_d "Scripts graváveis, rapto de tarefas" "Writable scripts, job hijacking" \
  "Scripts modifiables, détournement de tâches" "Scripts modificables, secuestro de tareas"
_msg v_caps "Capabilities do Linux" "Linux capabilities" \
  "Capacités Linux" "Capacidades de Linux"
_msg v_caps_d "Capabilities perigosas (ex.: cap_setuid)" \
  "Dangerous caps (e.g. cap_setuid)" \
  "Capacités dangereuses (ex. cap_setuid)" "Caps peligrosas (p. ej. cap_setuid)"
_msg v_procs "Processos a correr" "Running processes" \
  "Processus en cours" "Procesos en ejecución"
_msg v_procs_d "Processos root, binários próprios" "Root processes, custom binaries" \
  "Processus root, binaires maison" "Procesos root, binarios propios"
_msg v_creds "Credenciais e ficheiros" "Credentials & files" \
  "Identifiants et fichiers" "Credenciales y ficheros"
_msg v_creds_d "Configs, backups, chaves SSH, segredos" \
  "Configs, backups, SSH keys, secrets" \
  "Configs, sauvegardes, clés SSH, secrets" "Configs, copias, claves SSH, secretos"
_msg v_sysctl "Endurecimento do kernel" "Kernel hardening" \
  "Durcissement du noyau" "Endurecimiento del kernel"
_msg v_sysctl_d "/proc/sys (kptr, dmesg, perf, ptrace)" "/proc/sys (kptr, dmesg, perf, ptrace)" \
  "/proc/sys (kptr, dmesg, perf, ptrace)" "/proc/sys (kptr, dmesg, perf, ptrace)"
_msg esc_proc_ok "Processos root: binários em caminhos de confiança" \
  "Root processes: binaries in trusted paths" \
  "Processus root : binaires dans des chemins de confiance" "Procesos root: binarios en rutas de confianza"
_msg esc_proc_bad "Processos root de caminhos graváveis: %s" \
  "Root processes from writable paths: %s" \
  "Processus root depuis des chemins modifiables : %s" "Procesos root desde rutas escribibles: %s"
_msg esc_cred_ok "Credenciais e chaves sem leitura por outros" \
  "Credentials and keys not readable by others" \
  "Identifiants et clés non lisibles par d'autres" "Credenciales y claves no legibles por otros"
_msg esc_cred_bad "Ficheiros sensíveis legíveis por outros: %s" \
  "Sensitive files readable by others: %s" \
  "Fichiers sensibles lisibles par d'autres : %s" "Ficheros sensibles legibles por otros: %s"
_msg esc_cred_bak "Backups de ficheiros sensíveis legíveis por outros: %s" \
  "Backups of sensitive files readable by others: %s" \
  "Sauvegardes de fichiers sensibles lisibles par d'autres : %s" "Copias de ficheros sensibles legibles por otros: %s"

# Dicas de remediação: cada linha ❌/⚠️ do --status diz o que fazer a seguir.
# São texto apenas — o relatório continua a não alterar nada.
_msg hint_menu "→ menu: %s" "→ menu: %s" \
  "→ menu : %s" "→ menú: %s"
_msg hint_sub "→ menu: %s → %s" "→ menu: %s → %s" \
  "→ menu : %s → %s" "→ menú: %s → %s"
_msg hint_cmd "→ %s" "→ %s" \
  "→ %s" "→ %s"
_msg hint_root "→ corre com sudo para verificar" "→ run with sudo to check" \
  "→ lancez avec sudo pour vérifier" "→ ejecútalo con sudo para comprobar"
_msg hint_unsup "nesta distro só o --status funciona" "on this distro only --status works" \
  "sur cette distribution, seul --status fonctionne" "en esta distro solo funciona --status"
_msg hint_syntax "corrige o sshd_config e testa com sudo sshd -t" "fix sshd_config and test with sudo sshd -t" \
  "corrigez sshd_config et testez avec sudo sshd -t" "corrige sshd_config y prueba con sudo sshd -t"
_msg hint_sudo "revê as entradas com sudo visudo" "review the entries with sudo visudo" \
  "vérifiez les entrées avec sudo visudo" "revisa las entradas con sudo visudo"
_msg hint_suid "confirma o pacote: dpkg -S <ficheiro> ou rpm -qf <ficheiro>" \
  "check the package: dpkg -S <file> or rpm -qf <file>" \
  "vérifiez le paquet : dpkg -S <fichier> ou rpm -qf <fichier>" "comprueba el paquete: dpkg -S <fichero> o rpm -qf <fichero>"
_msg hint_cron "tira a escrita a outros: sudo chmod o-w <caminho>" \
  "remove other-write: sudo chmod o-w <path>" \
  "retirez l'écriture pour les autres : sudo chmod o-w <chemin>" "quita la escritura de otros: sudo chmod o-w <ruta>"
_msg hint_caps "remove a capability: sudo setcap -r <binário>" \
  "drop the capability: sudo setcap -r <binary>" \
  "retirez la capability : sudo setcap -r <binaire>" "quita la capability: sudo setcap -r <binario>"
_msg hint_getcap "instala o pacote libcap2-bin" "install the libcap2-bin package" \
  "installez le paquet libcap2-bin" "instala el paquete libcap2-bin"
_msg hint_sys "endurece em /etc/sysctl.d/99-hardening.conf e corre sudo sysctl --system" \
  "harden in /etc/sysctl.d/99-hardening.conf and run sudo sysctl --system" \
  "durcissez dans /etc/sysctl.d/99-hardening.conf puis sudo sysctl --system" "endurece en /etc/sysctl.d/99-hardening.conf y ejecuta sudo sysctl --system"
_msg hint_proc "move o binário para /usr e reinicia o serviço" \
  "move the binary to /usr and restart the service" \
  "déplacez le binaire dans /usr et redémarrez le service" "mueve el binario a /usr y reinicia el servicio"
_msg hint_cred "fecha as permissões: sudo chmod 600 <ficheiro>" \
  "tighten permissions: sudo chmod 600 <file>" \
  "resserrez les droits : sudo chmod 600 <fichier>" "ajusta los permisos: sudo chmod 600 <fichero>"
_msg hint_cred_bak "remove o backup ou faz sudo chmod 600 <ficheiro>" \
  "delete the backup or sudo chmod 600 <file>" \
  "supprimez la sauvegarde ou sudo chmod 600 <fichier>" "borra la copia o ejecuta sudo chmod 600 <fichero>"
_msg mon_esc_label "ESCALADA" "ESCALATION" \
  "ESCALADE" "ESCALADA"
_msg mon_esc_ok "sem vetores óbvios" "no obvious vectors" \
  "aucun vecteur évident" "sin vectores evidentes"
_msg mon_esc_crit "%s crítico(s)" "%s critical" \
  "%s critique(s)" "%s crítico(s)"
_msg mon_esc_warn "%s aviso(s)" "%s warning(s)" \
  "%s avertissement(s)" "%s aviso(s)"
_msg mon_esc_pending "auditoria em curso…" "audit in progress…" \
  "audit en cours…" "auditoría en curso…"

_msg log_note "Log: %s" "Log: %s" \
  "Journal : %s" "Registro: %s"
_msg restarting "A reiniciar o SSH..." "Restarting SSH..." \
  "Redémarrage de SSH..." "Reiniciando SSH..."
_msg ok_done "Concluído." "Done." \
  "Terminé." "Hecho."
_msg cancelled "Cancelado. Nada foi alterado." "Cancelled. Nothing was changed." \
  "Annulé. Rien n'a été modifié." "Cancelado. No se cambió nada."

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

# O whiptail e o dialog desenham num ecrã alternativo. Ao fechar, o terminal
# volta a mostrar o que estava por baixo — o prompt e os comandos anteriores —
# e durante um instante parece que o programa saiu a meio. Limpar o fundo antes
# de abrir cada caixa faz com que ao fechar apareça um ecrã limpo. Escreve em
# stderr porque a resposta dos menus é apanhada por $(...).
ui_clean() {
  case "${UI:-text}" in
    whiptail|dialog) printf '\033[H\033[2J' >&2 ;;
  esac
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
  # Sessões SSH costumam ter TERM=dumb: o whiptail precisa de um terminal real.
  case "${TERM:-dumb}" in dumb|"") export TERM=xterm;; esac
  if have whiptail; then UI="whiptail"
  elif have dialog; then UI="dialog"
  else UI="text"; fi
}

# Regra com o titulo, de largura fixa: fecha a caixa mesmo com titulos longos.
ui_rule() {
  local n=$((58 - ${#1})) dashes
  [ "$n" -lt 6 ] && n=6
  printf -v dashes '%*s' "$n" ''
  printf '%s╭─ %s %s╮%s\n' "$UI_H" "$1" "${dashes// /─}" "$UI_0"
}

# Tamanho da caixa limitado ao terminal: com 24 linhas o whiptail falha com
# dimensoes maiores do que o ecra.
ui_dims() { # max_h max_w -> "h w"
  local h=$1 w=$2 tl=${LINES:-0} tw=${COLUMNS:-0}
  [ "$tl" -gt 0 ] || tl="$(tput lines 2>/dev/null || echo 24)"
  [ "$tw" -gt 0 ] || tw="$(tput cols 2>/dev/null || echo 80)"
  case "$tl" in ''|*[!0-9]*) tl=24;; esac
  case "$tw" in ''|*[!0-9]*) tw=80;; esac
  [ "$h" -le $((tl - 2)) ] || h=$((tl - 2))
  [ "$w" -le $((tw - 4)) ] || w=$((tw - 4))
  [ "$h" -ge 10 ] || h=10
  [ "$w" -ge 40 ] || w=40
  printf '%s %s' "$h" "$w"
}

ui_menu() { # title text "key|Label|Description"...
  local title="$1" text="$2"; shift 2
  local -a keys=() labels=() descs=() args=()
  local it rest ans i n mh mw mlist
  for it in "$@"; do
    keys+=("${it%%|*}")
    rest="${it#*|}"
    labels+=("${rest%%|*}")
    descs+=("${rest#*|}")
  done
  ui_clean
  if [ "$UI" = "whiptail" ] || [ "$UI" = "dialog" ]; then
    read -r mh mw <<< "$(ui_dims 24 100)"
    # Lista de uma só coluna, numerada. Em duas colunas o whiptail alinha a
    # descrição à largura do maior rótulo: deixa um vão enorme à esquerda e
    # encosta o texto à direita, que depois sai cortado.
    local avail=$((mw - 9)) item
    for i in "${!keys[@]}"; do
      item="${labels[$i]}"
      # a descrição só entra se couber inteira — nunca a cortar a meio
      if [ -n "${descs[$i]}" ] && [ $(( ${#item} + ${#descs[$i]} + 5 )) -le "$avail" ]; then
        item="$item  ·  ${descs[$i]}"
      fi
      args+=("$((i + 1))" "$item")
    done
    mlist=$((mh - 8))
    [ "$mlist" -le "${#keys[@]}" ] || mlist="${#keys[@]}"
    [ "$mlist" -ge 4 ] || mlist=4
    if [ "$UI" = "whiptail" ]; then
      ans="$(whiptail --title "$title" --ok-button "$(t b_ok)" --cancel-button "$(t b_cancel)" \
        --menu "$text" "$mh" "$mw" "$mlist" "${args[@]}" 3>&1 1>&2 2>&3)" || return 1
    else
      ans="$(dialog --title "$title" --ok-label "$(t b_ok)" --cancel-label "$(t b_cancel)" \
        --menu "$text" "$mh" "$mw" "$mlist" "${args[@]}" 3>&1 1>&2 2>&3)" || return 1
    fi
    # o menu devolve o número da entrada, não o texto (que pode repetir-se)
    if [[ "$ans" =~ ^[0-9]+$ ]] && [ "$ans" -ge 1 ] && [ "$ans" -le "${#keys[@]}" ]; then
      printf '%s' "${keys[$((ans - 1))]}"
    fi
    return 0
  fi
  printf '\n' >&2
  ui_rule "$title" >&2
  printf '%s\n\n' "$text" >&2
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
  local title="$1" text="$2" mh mw
  ui_clean
  read -r mh mw <<< "$(ui_dims 22 80)"
  if [ "$UI" = "whiptail" ]; then
    whiptail --title "$title" --ok-button "$(t b_ok)" --msgbox "$text" "$mh" "$mw"
  elif [ "$UI" = "dialog" ]; then
    dialog --title "$title" --ok-label "$(t b_ok)" --msgbox "$text" "$mh" "$mw"
  else
    printf '\n'
    ui_rule "$title"
    printf '%s\n' "$text"
    pause
  fi
}

ui_textbox() { # title text
  local title="$1" text="$2" f mh mw
  f="$(mktemp 2>/dev/null || echo "/tmp/sshield.$$.txt")"
  printf '%s\n' "$text" > "$f"
  ui_clean
  read -r mh mw <<< "$(ui_dims 30 100)"
  if [ "$UI" = "whiptail" ]; then
    whiptail --title "$title" --ok-button "$(t b_ok)" --scrolltext --textbox "$f" "$mh" "$mw"
  elif [ "$UI" = "dialog" ]; then
    dialog --title "$title" --ok-label "$(t b_ok)" --textbox "$f" "$mh" "$mw"
  else
    printf '\n'
    ui_rule "$title"
    printf '%s\n' "$text"
    pause
  fi
  rm -f "$f"
}

ui_yesno() { # title text [no]
  local title="$1" text="$2" def="${3:-yes}" ans mh mw
  ui_clean
  read -r mh mw <<< "$(ui_dims 20 80)"
  if [ "$UI" = "whiptail" ]; then
    whiptail --title "$title" --yes-button "$(t b_yes)" --no-button "$(t b_no)" \
      --yesno "$text" "$mh" "$mw"
    return $?
  elif [ "$UI" = "dialog" ]; then
    dialog --title "$title" --yes-label "$(t b_yes)" --no-label "$(t b_no)" \
      --yesno "$text" "$mh" "$mw"
    return $?
  fi
  printf '\n%s%s%s\n%s [%s/%s] ' "$UI_H" "$title" "$UI_0" "$text" "$(t b_y)" "$(t b_n)"
  read -r ans || return 1
  ans="${ans:-$def}"
  case "$ans" in s|S|y|Y|o|O|sim|yes|oui|si|sí) return 0;; *) return 1;; esac
}

ui_input() { # title prompt default
  local title="$1" prompt="$2" def="${3:-}" ans mh mw
  ui_clean
  read -r mh mw <<< "$(ui_dims 12 80)"
  if [ "$UI" = "whiptail" ]; then
    whiptail --title "$title" --inputbox "$prompt" "$mh" "$mw" "$def" 3>&1 1>&2 2>&3
    return $?
  elif [ "$UI" = "dialog" ]; then
    dialog --title "$title" --inputbox "$prompt" "$mh" "$mw" "$def" 3>&1 1>&2 2>&3
    return $?
  fi
  printf '\n%s%s%s\n%s [%s]: ' "$UI_H" "$title" "$UI_0" "$prompt" "$def" >&2
  read -r ans || return 1
  [ -n "$ans" ] || ans="$def"
  printf '%s' "$ans"
}

# -----------------------------------------------------------------------------
# Deteção do sistema
# -----------------------------------------------------------------------------
detect_distro() {
  # --sim-distro ID força uma família (só com --dry-run) para testar os
  # caminhos dnf/yum/firewalld/SELinux numa máquina que não os tem.
  if [ -n "$SIM_DISTRO" ] && $DRY_RUN; then
    DISTRO_ID="$SIM_DISTRO"
    case "$SIM_DISTRO" in
      rhel|centos|centos-stream|almalinux|alma|rocky|fedora|ol|oracle|amzn|cloudlinux)
        DISTRO_LIKE="rhel fedora"; FAMILY="rhel";;
      *) DISTRO_LIKE="debian"; FAMILY="debian";;
    esac
    DISTRO_NAME="$SIM_DISTRO (simulado)"
    DISTRO_VER="sim"
    SUPPORTED=1
    return
  fi
  if $DRY_RUN; then
    DISTRO_ID="ubuntu"; DISTRO_LIKE="debian"; DISTRO_NAME="Ubuntu 24.04 LTS (simulado)"; DISTRO_VER="sim"; SUPPORTED=1; FAMILY="debian"
    return
  fi
  if [ -r /etc/os-release ]; then
    # Lido com sed e não com '.': o os-release define VERSION e sobrepunha a nossa.
    DISTRO_ID="$(sed -n 's/^ID=//p' /etc/os-release | tr -d '"' | head -n1)"
    DISTRO_LIKE="$(sed -n 's/^ID_LIKE=//p' /etc/os-release | tr -d '"' | head -n1)"
    DISTRO_NAME="$(sed -n 's/^PRETTY_NAME=//p' /etc/os-release | tr -d '"' | head -n1)"
    DISTRO_VER="$(sed -n 's/^VERSION_ID=//p' /etc/os-release | tr -d '"' | head -n1)"
  fi
  DISTRO_ID="${DISTRO_ID:-unknown}"
  DISTRO_NAME="${DISTRO_NAME:-$DISTRO_ID}"
  case "$DISTRO_ID" in
    ubuntu|debian|linuxmint|pop|elementary|raspbian|kali|mx|zorin|neon|devuan|tuxedo)
      FAMILY="debian";;
    rhel|centos|centos-stream|almalinux|alma|rocky|fedora|ol|oracle|amzn|cloudlinux|virtuozzo)
      FAMILY="rhel";;
    *)
      case " $DISTRO_LIKE " in
        *debian*|*ubuntu*) FAMILY="debian";;
        *rhel*|*fedora*|*centos*) FAMILY="rhel";;
        *) FAMILY="unknown";;
      esac;;
  esac
  case "$FAMILY" in debian|rhel) SUPPORTED=1;; *) SUPPORTED=0;; esac
}

selinux_state() {
  if have getenforce; then getenforce 2>/dev/null || printf 'Absent'; else printf 'Absent'; fi
}

selinux_on() {
  case "${SELINUX:-Absent}" in Enforcing|Permissive) return 0;; *) return 1;; esac
}

# Escolhe gestor de pacotes, firewall e estado do SELinux para a família detetada.
detect_tools() {
  case "$FAMILY" in
    debian) if have apt-get; then PKG="apt"; else PKG=""; fi;;
    rhel)   if have dnf; then PKG="dnf"; elif have yum; then PKG="yum"; else PKG=""; fi;;
    *)      if have apt-get; then PKG="apt"; elif have dnf; then PKG="dnf"; elif have yum; then PKG="yum"; else PKG=""; fi;;
  esac
  if have firewall-cmd; then FIREWALL="firewalld"
  elif have ufw; then FIREWALL="ufw"
  else FIREWALL="none"; fi
  SELINUX="$(selinux_state)"
  # Simulação: assumir as ferramentas da família pedida, mesmo ausentes aqui.
  if $DRY_RUN && [ -n "$SIM_DISTRO" ]; then
    case "$FAMILY" in
      rhel)
        PKG="${SIM_PKG:-dnf}"
        FIREWALL="firewalld"
        [ "$SELINUX" = Absent ] && SELINUX="${SIM_SELINUX:-Enforcing}";;
      *)
        PKG="${SIM_PKG:-apt}"
        [ "$FIREWALL" = none ] && FIREWALL="${SIM_FW:-ufw}";;
    esac
  fi
  log "distro=$DISTRO_ID família=$FAMILY pkgs=$PKG firewall=$FIREWALL selinux=$SELINUX"
}

pkg_label() {
  case "$PKG" in
    apt) printf 'apt (Debian/Ubuntu)';;
    dnf) printf 'dnf (RHEL family)';;
    yum) printf 'yum (RHEL family)';;
    *) printf '%s' "$(t distro_nopkg)";;
  esac
}

pkg_act_label() { # update|upgrade|both
  case "$1" in
    update) printf 'update';;
    upgrade) printf 'upgrade';;
    both) printf '%s' "$(t pk_act_both)";;
    *) printf '%s' "$1";;
  esac
}

firewall_label() {
  case "$FIREWALL" in
    ufw) printf 'UFW';;
    firewalld) printf 'firewalld';;
    *) printf '%s' "$(t distro_nofw)";;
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

# Cria (e imprime) uma pasta de snapshot que ainda não exista: dois passos
# seguidos no mesmo segundo não podem partilhar a mesma pasta, senão a segunda
# cópia caía dentro da primeira (sshd_config.d/sshd_config.d).
new_snapshot_dir() { # prefixo (opcional)
  local prefix="${1:-}" stamp base n=1
  stamp="$(date '+%Y%m%d-%H%M%S')"
  base="$BACKUP_DIR/$prefix$stamp"
  while [ -e "$base" ]; do n=$(( n + 1 )); base="$BACKUP_DIR/$prefix$stamp-$n"; done
  mkdir -p "$base" || return 1
  printf '%s\n' "$base"
}

# Copia o estado atual: sshd_config, sshd_config.d inteiro e override do socket.
snapshot() { # dir
  local dir="$1"
  mkdir -p "$dir" || return 1
  if [ -f "$SSHD_CONFIG" ]; then cp -a "$SSHD_CONFIG" "$dir/sshd_config" || return 1; fi
  if [ -d "$DROPIN_DIR" ]; then
    # copiar o CONTEÚDO, não a pasta: com o destino já criado, 'cp -a origem
    # destino' aninhava a pasta dentro dela própria
    mkdir -p "$dir/sshd_config.d" || return 1
    cp -a "$DROPIN_DIR/." "$dir/sshd_config.d/" || return 1
  fi
  if [ -f "$SOCKET_CONF" ]; then cp -a "$SOCKET_CONF" "$dir/99-sshield.socket.conf" || return 1; fi
  return 0
}

ensure_backup() {
  if [ -n "$BK_DIR" ] && [ -d "$BK_DIR" ]; then return 0; fi
  local dir
  dir="$(new_snapshot_dir)" || return 1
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
    # só ficheiros: um snapshot antigo com sshd_config.d aninhado não volta a
    # espalhar essa pasta por /etc/ssh
    local f
    for f in "$dir/sshd_config.d"/*; do
      [ -f "$f" ] || continue
      cp -a "$f" "$DROPIN_DIR/" || rc=1
    done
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

# Texto do sshd_config principal com o Include de sshd_config.d à frente.
main_with_include() {
  [ -f "$SSHD_CONFIG" ] || return 1
  printf '# SSHield: inclui os ficheiros de sshd_config.d\n'
  printf 'Include /etc/ssh/sshd_config.d/*.conf\n\n'
  cat "$SSHD_CONFIG"
}

include_present() {
  grep -qiE '^[[:space:]]*Include[[:space:]]+.*sshd_config\.d' "$SSHD_CONFIG" 2>/dev/null
}

# Garante que o sshd_config inclui sshd_config.d/*.conf (senão o drop-in é ignorado).
ensure_include() {
  [ -f "$SSHD_CONFIG" ] || return 1
  include_present && return 0
  ensure_backup || return 1
  local tmp
  tmp="$(mktemp 2>/dev/null || echo "$SSHD_CONFIG.tmp.$$")"
  if ! main_with_include > "$tmp"; then rm -f "$tmp"; return 1; fi
  if ! cat "$tmp" > "$SSHD_CONFIG"; then rm -f "$tmp"; return 1; fi
  rm -f "$tmp"
  log "Include adicionado a $SSHD_CONFIG"
}

# Cabeçalho do drop-in. A data fica fixa por execução para que a
# pré-visualização mostre exactamente o que depois é escrito.
dropin_header() {
  [ -n "${DROPIN_TS:-}" ] || DROPIN_TS="$(date '+%Y-%m-%d %H:%M:%S')"
  printf '# SSHield %s — endurecimento SSH / SSH hardening\n' "$VERSION"
  printf '# Autor: %s\n' "$AUTHOR"
  printf '# Gerado: %s\n' "$DROPIN_TS"
  printf '# Backup do original: %s\n' "$BACKUP_DIR"
  printf '# Reverter: sudo ./sshield.sh  →  Desfazer\n\n'
}

dropin_init() {
  [ -f "$DROPIN" ] && return 0
  ensure_dirs || return 1
  ensure_include || return 1
  if ! dropin_header > "$DROPIN"; then return 1; fi
  chmod 644 "$DROPIN" 2>/dev/null || true
  log "criado $DROPIN"
}

# Texto do ficheiro depois de definir key=value (não escreve nada).
file_with_key() { # file key value
  local f="$1" k="$2" v="$3"
  if [ ! -f "$f" ]; then printf '%s %s\n' "$k" "$v"; return 0; fi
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
  ' "$f"
}

file_set_key() { # file key value
  local f="$1" tmp
  tmp="$(mktemp 2>/dev/null || echo "$f.tmp.$$")"
  if ! file_with_key "$1" "$2" "$3" > "$tmp"; then rm -f "$tmp"; return 1; fi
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

# --- Verificação do estado efetivo -------------------------------------------
# Depois de cada passo que escreve configuração, confere-se o que o sshd -T
# devolve e, quando o serviço foi reiniciado, se a porta está mesmo à escuta.
# Uma divergência repõe o snapshot do passo em vez de deixar o servidor num
# estado que "parece aplicado" mas não está.

# Portas TCP à escuta (ss, com netstat como alternativa).
listen_any() { # porta
  if have ss; then grep -qE "[:.]$1\$" < <(ss -ltn 2>/dev/null | awk '{ print $4 }')
  elif have netstat; then grep -qE "[:.]$1\$" < <(netstat -ltn 2>/dev/null | awk '{ print $4 }')
  else return 2; fi
}

# Espera que a porta apareça à escuta (o sshd demora um instante a reiniciar).
# 0 = à escuta, ou não verificável neste sistema.
wait_listen() { # porta [segundos]
  if $DRY_RUN; then log "DRY-RUN: escuta em $1/tcp (não verificada)"; return 0; fi
  local p="$1" waited=0 max="${2:-6}" rc
  while [ "$waited" -lt "$max" ]; do
    listen_any "$p"; rc=$?
    [ "$rc" -eq 2 ] && { log "verificação: sem ss/netstat, escuta não conferida"; return 0; }
    [ "$rc" -eq 0 ] && return 0
    sleep 1; waited=$(( waited + 1 ))
  done
  return 1
}

# verify_effective <titulo> <porta|""> <Chave=Valor>...
# 0 = tudo como pretendido; 1 = divergiu (snapshot reposto e msgbox mostrada).
verify_effective() {
  local title="$1" port="${2:-}" item key want got diffs="" n=0 extra
  if [ "$#" -ge 2 ]; then shift 2; else shift; fi
  for item in "$@"; do
    key="${item%%=*}"; want="${item#*=}"
    got="$(effective "$key")"
    [ "$got" = "$want" ] && continue
    n=$(( n + 1 ))
    diffs="${diffs}  • ${key}: ${got:-?} → ${want}"$'\n'
    log "verificação: $key efectivo='${got:-}' pretendido='$want'"
  done
  if [ -n "$port" ] && ! wait_listen "$port"; then
    n=$(( n + 1 ))
    diffs="${diffs}$(t s_verify_nolisten "$port")"$'\n'
    log "verificação: nada à escuta em $port/tcp"
  fi
  if [ "$n" -eq 0 ]; then
    log "verificação ok:${*:+ $*}${port:+ | porta $port}"
    return 0
  fi
  if [ -n "$BK_DIR" ] && [ -d "$BK_DIR" ]; then
    if rollback_ssh "estado efectivo divergente"; then extra="$(t s_rolled_back)"
    else extra="$(t s_rollback_fail "$BK_DIR" "$LOGFILE")"; fi
  else
    extra="$(t s_verify_nobk "$LOGFILE")"
  fi
  ui_msgbox "$title" "$(t s_verify_bad "$diffs")"$'\n\n'"$extra"
  return 1
}

# --- Guarda anti-lockout -----------------------------------------------------
# Antes de mudar a porta ou fechar a 22, agenda-se (systemd-run) um restauro do
# snapshot para daqui a GUARD_SECS segundos. Se o admin confirmar que ainda
# entra, cancela; se se trancar fora, o servidor volta sozinho ao estado anterior.
guard_available() { have systemd-run && have systemctl; }

guard_arm() { # snapshot-dir — imprime o nome da unidade
  local dir="$1" unit
  if $DRY_RUN; then log "DRY-RUN: guarda de ${GUARD_SECS}s sobre $dir"; printf 'dry-run-guard'; return 0; fi
  guard_available || return 2
  unit="sshield-guard-$(date +%s)"
  mkdir -p "$STATE_DIR" 2>/dev/null && chmod 700 "$STATE_DIR" 2>/dev/null
  printf 'unit=%s\ndir=%s\nsecs=%s\n' "$unit" "$dir" "$GUARD_SECS" > "$GUARD_FILE" 2>/dev/null || true
  if ! sys systemd-run --quiet --collect --on-active="${GUARD_SECS}s" \
        --unit="$unit" --description="SSHield anti-lockout guard" \
        "$SELF_ABS" --restore-guard "$dir"; then
    rm -f "$GUARD_FILE" 2>/dev/null || true
    return 1
  fi
  log "guarda armada: $unit (${GUARD_SECS}s)"
  printf '%s' "$unit"
}

guard_cancel() { # [unidade]
  local unit="${1:-}"
  if [ -z "$unit" ] && [ -f "$GUARD_FILE" ]; then
    unit="$(sed -n 's/^unit=//p' "$GUARD_FILE" 2>/dev/null | head -n1)"
  fi
  [ -n "$unit" ] || { rm -f "$GUARD_FILE" 2>/dev/null || true; return 0; }
  if $DRY_RUN; then log "DRY-RUN: cancelar guarda $unit"; rm -f "$GUARD_FILE" 2>/dev/null || true; return 0; fi
  sys systemctl stop "$unit.timer" "$unit.service" >/dev/null 2>&1 || true
  rm -f "$GUARD_FILE" 2>/dev/null || true
  log "guarda cancelada: $unit"
}

# Um snapshot do SSHield é uma pasta com a cópia do sshd_config dentro.
is_snapshot_dir() { [ -d "${1:-}" ] && [ -f "$1/sshd_config" ]; }

# Executado pela unidade temporária: repõe o snapshot e volta a abrir a 22.
restore_guard() { # dir
  local dir="${1:-}" out rc=0
  # Sem esta verificação um caminho qualquer que exista (ex.: /tmp) "repunha"
  # nada e o script anunciava sucesso.
  if ! is_snapshot_dir "$dir"; then
    printf '%s\n' "$(t err_guard_dir)" >&2
    return 2
  fi
  # A reposição escreve em /etc/ssh: sem root falharia a meio, por isso o
  # pedido de sudo vem antes de tocar em qualquer ficheiro. (Também é o que
  # torna a verificação acima fiável: /var/backups/sshield é 0700 do root.)
  if ! $DRY_RUN && [ "$(id -u)" -ne 0 ]; then
    printf '%s\n' "$(t need_root_t)" "$(t need_root_text)" >&2
    return 1
  fi
  log "guarda: disparada, repondo $dir"
  if ! restore_snapshot "$dir"; then
    log "guarda: falhou a reposição de $dir"
    printf '%s\n' "$(t s_guard_fire_fail "$LOGFILE")"
    return 1
  fi
  # Repor a configuração não chega se a 22 estiver fechada na firewall.
  fw_open 22 >/dev/null 2>&1 || log "guarda: não abri a 22 na firewall (sigo mesmo assim)"
  out="$(sshd_test)" || rc=$?
  if [ "$rc" -ne 0 ]; then
    log "guarda: sshd -t falhou: $out"
    printf '%s\n' "$(t s_guard_fire_fail "$LOGFILE")"
    return 1
  fi
  if ! reload_ssh; then
    log "guarda: o serviço não reiniciou"
    printf '%s\n' "$(t s_guard_fire_fail "$LOGFILE")"
    return 1
  fi
  rm -f "$GUARD_FILE" 2>/dev/null || true
  log "guarda: reposto e sshd recarregado"
  printf '%s\n' "$(t s_guard_fired "$dir")"
  return 0
}

# --- Pré-visualização do que vai mudar ---------------------------------------
# Texto do drop-in depois de aplicar os pares key value (sem escrever nada).
dropin_with() { # key value [key value...]
  local tmp out
  tmp="$(mktemp 2>/dev/null || echo "/tmp/sshield-dropin.$$")" || return 1
  if [ -f "$DROPIN" ]; then cat "$DROPIN" > "$tmp"; else dropin_header > "$tmp"; fi
  while [ "$#" -ge 2 ]; do
    out="$(file_with_key "$tmp" "$1" "$2")" || { rm -f "$tmp"; return 1; }
    printf '%s' "$out" > "$tmp"
    shift 2
  done
  cat "$tmp"
  rm -f "$tmp"
}

# Diff unificado entre o ficheiro e o texto proposto (vazio se nada muda).
diff_preview() { # ficheiro texto-novo
  local f="$1" new="$2" tmp out
  tmp="$(mktemp 2>/dev/null || echo "/tmp/sshield-diff.$$")" || return 1
  printf '%s' "$new" > "$tmp"
  [ -n "$new" ] && [ "${new: -1}" != $'\n' ] && printf '\n' >> "$tmp"
  if [ -f "$f" ]; then
    out="$(diff -u --label "$f (atual)" --label "$f (novo)" "$f" "$tmp" 2>/dev/null)"
  else
    out="$(diff -u --label "$f (inexistente)" --label "$f (novo)" /dev/null "$tmp" 2>/dev/null)"
  fi
  rm -f "$tmp"
  printf '%s' "$out"
}

# preview_step <titulo> <ficheiro> <texto> [<ficheiro> <texto>...]
# Mostra o diff num textbox e pede a confirmação do passo.
preview_step() {
  local title="$1" body="" f t d
  shift
  while [ "$#" -ge 2 ]; do
    f="$1"; t="$2"; shift 2
    d="$(diff_preview "$f" "$t")"
    [ -n "$d" ] && body="${body}${d}"$'\n'
  done
  if [ -z "$body" ]; then
    body="$(t s_preview_none)"
  else
    body="$(t s_preview_hint)"$'\n\n'"$body"
  fi
  log "pré-visualização: $title"
  ui_textbox "$title" "$body"
  if ! ui_yesno "$(t confirm_t)" "$(t confirm_apply)"; then
    ui_msgbox "$(t confirm_t)" "$(t cancelled)"
    return 1
  fi
}

# Pré-visualiza pares key value no drop-in (e o Include, se faltar).
preview_dropin() { # titulo key value...
  local title="$1"; shift
  local newd
  local -a pv=()
  newd="$(dropin_with "$@")" || return 1
  pv=("$DROPIN" "$newd")
  if [ -f "$SSHD_CONFIG" ] && ! include_present; then
    pv=("$SSHD_CONFIG" "$(main_with_include)" "${pv[@]}")
  fi
  preview_step "$title" "${pv[@]}"
}

ufw_installed() { have ufw; }

ufw_active() {
  if $DRY_RUN; then return 1; fi
  ufw_installed || return 1
  grep -qi '^Status: active' <<< "$(ufw status 2>/dev/null)"
}

ufw_has_rule() { # port
  if $DRY_RUN; then return 1; fi
  grep -qE "^$1(/tcp)?[[:space:]]" <<< "$(ufw status 2>/dev/null)"
}

# -----------------------------------------------------------------------------
# Firewall: UFW (Debian) ou firewalld (RHEL family)
# -----------------------------------------------------------------------------
fw_active() {
  case "$FIREWALL" in
    ufw) ufw_active;;
    firewalld)
      if $DRY_RUN; then
        if [ -n "$SIM_DISTRO" ]; then return 0; else return 1; fi
      fi
      have firewall-cmd && firewall-cmd --state >/dev/null 2>&1;;
    *) return 1;;
  esac
}

# A regra que fw_limit cria (rich rule com limite). O firewalld deixa de
# listar a porta solta quando ela é convertida numa rich rule, por isso a
# query à porta não chega: sem isto o --status acusa em falso e o passo da
# porta volta a abrir a porta sem limite.
fw_has_limited_rule() { # port
  local p="$1" rule
  rule="rule family=ipv4 port port=$p protocol=tcp limit value=6/m accept"
  firewall-cmd --quiet --permanent --query-rich-rule="$rule" >/dev/null 2>&1 && return 0
  # firewalld antigo não conhece --query-rich-rule: comparar o texto listado
  # (os atributos aparecem entre aspas em --list-rich-rules)
  firewall-cmd --permanent --list-rich-rules 2>/dev/null \
    | grep -qE "port port=\"?$p\"?[[:space:]].*limit value=\"?6/m\"?"
}

fw_has_rule() { # port
  local p="$1"
  case "$FIREWALL" in
    ufw) ufw_has_rule "$p";;
    firewalld)
      if $DRY_RUN; then return 1; fi
      firewall-cmd --quiet --query-port="$p/tcp" >/dev/null 2>&1 && return 0
      firewall-cmd --quiet --permanent --query-port="$p/tcp" >/dev/null 2>&1 && return 0
      fw_has_limited_rule "$p" && return 0
      [ "$p" = "22" ] && firewall-cmd --quiet --query-service=ssh >/dev/null 2>&1 && return 0
      return 1;;
    *) return 1;;
  esac
}

fw_open() { # port — abrir antes de mexer no sshd
  local p="$1"
  case "$FIREWALL" in
    ufw) sys ufw allow "$p/tcp";;
    firewalld)
      sys firewall-cmd --permanent --add-port="$p/tcp" || return 1
      sys firewall-cmd --reload || return 1;;
    *) log "sem firewall detetado: nada a abrir"; return 0;;
  esac
}

fw_limit() { # port -> nota (stdout)
  local p="$1"
  case "$FIREWALL" in
    ufw)
      if sys ufw limit "$p/tcp"; then printf '%s' "$(t fw_note_ufw_limit "$p")"
      else
        log "aviso: 'ufw limit $p/tcp' falhou; a aplicar allow"
        sys ufw allow "$p/tcp" || log "aviso: UFW não aceitou allow $p/tcp"
        printf '%s' "$(t fw_note_ufw_allow "$p")"
      fi;;
    firewalld)
      if sys firewall-cmd --permanent --add-rich-rule="rule family=ipv4 port port=$p protocol=tcp limit value=6/m accept"; then
        sys firewall-cmd --permanent --remove-port="$p/tcp" >/dev/null 2>&1 || true
        sys firewall-cmd --reload >/dev/null 2>&1 || log "aviso: firewalld reload falhou"
        printf '%s' "$(t fw_note_fwd "$p")"
      else
        log "aviso: rich rule falhou; a abrir a porta sem limite"
        sys firewall-cmd --permanent --add-port="$p/tcp" >/dev/null 2>&1 || true
        sys firewall-cmd --reload >/dev/null 2>&1 || true
        printf '%s' "$(t fw_note_fwd_allow "$p")"
      fi;;
    *) printf '%s' "$(t s_validate_firewall_off)";;
  esac
}

fw_close() { # port
  local p="$1"
  case "$FIREWALL" in
    ufw)
      if ufw_has_rule "$p"; then
        sys ufw delete allow "$p/tcp" || true
        sys ufw delete limit "$p/tcp" || true
        sys ufw delete allow "$p" || true
        sys ufw delete limit "$p" || true
        log "regras da porta $p removidas do ufw"
      else
        log "sem regras da porta $p no ufw"
      fi;;
    firewalld)
      sys firewall-cmd --permanent --remove-port="$p/tcp" >/dev/null 2>&1 || true
      sys firewall-cmd --permanent --remove-rich-rule="rule family=ipv4 port port=$p protocol=tcp limit value=6/m accept" >/dev/null 2>&1 || true
      if [ "$p" = "22" ]; then sys firewall-cmd --permanent --remove-service=ssh >/dev/null 2>&1 || true; fi
      sys firewall-cmd --reload >/dev/null 2>&1 || true
      log "regras da porta $p removidas do firewalld";;
    *) log "sem firewall detetado: nada a fechar";;
  esac
}

# -----------------------------------------------------------------------------
# SELinux (só RHEL family; noutras distros fica 'Absent')
# -----------------------------------------------------------------------------
selinux_has_port() { # port
  selinux_on || return 1
  if $DRY_RUN; then return 1; fi
  have semanage || return 1
  semanage port -l 2>/dev/null | awk -v p="$1" '
    $1 == "ssh_port_t" { n=split($3, a, ","); for (i=1;i<=n;i++) if (a[i] == p) found=1 }
    END { exit !found }'
}

selinux_label_port() { # port
  selinux_on || return 0
  local p="$1"
  if $DRY_RUN; then log "DRY-RUN: semanage port -a -t ssh_port_t -p tcp $p"; return 0; fi
  if ! have semanage; then
    log "semanage ausente: a instalar policycoreutils-python-utils"
    pkg_install policycoreutils-python-utils >/dev/null 2>&1 || true
  fi
  have semanage || { log "semanage continua ausente"; return 1; }
  if selinux_has_port "$p"; then sys semanage port -m -t ssh_port_t -p tcp "$p"
  else sys semanage port -a -t ssh_port_t -p tcp "$p"; fi
}

# -----------------------------------------------------------------------------
# Pacotes: apt (Debian) ou dnf/yum (RHEL family)
# -----------------------------------------------------------------------------
pkg_install() { # pkgs...
  [ "$#" -gt 0 ] || return 0
  case "$PKG" in
    apt) sys_sh "DEBIAN_FRONTEND=noninteractive apt-get install -y -qq $*";;
    dnf) sys dnf -y install "$@";;
    yum) sys yum -y install "$@";;
    *) log "sem gestor de pacotes conhecido"; return 1;;
  esac
}

pkg_refresh() {
  case "$PKG" in
    apt) sys_sh "DEBIAN_FRONTEND=noninteractive apt-get update -qq";;
    dnf) sys dnf -q makecache;;
    yum) sys yum -q makecache;;
    *) return 1;;
  esac
}

pkg_upgrade_run() {
  case "$PKG" in
    apt) sys_sh "DEBIAN_FRONTEND=noninteractive apt-get -y -o Dpkg::Options::=--force-confdef -o Dpkg::Options::=--force-confold upgrade";;
    dnf) sys dnf -y upgrade;;
    yum) sys yum -y update;;
    *) return 1;;
  esac
}

# 0 = há atualizações; 1 = não há; 2 = não verificável (simulação)
pkg_has_updates() {
  local rc=0
  if $DRY_RUN; then log "DRY-RUN: consulta de atualizações"; return 2; fi
  case "$PKG" in
    apt) grep -q '^Inst ' <<< "$(apt-get -s -q upgrade 2>/dev/null)";;
    dnf) dnf -q check-update >/dev/null 2>&1; rc=$?; [ "$rc" -eq 100 ];;
    yum) yum -q check-update >/dev/null 2>&1; rc=$?; [ "$rc" -eq 100 ];;
    *) return 2;;
  esac
}

pkg_state_dir() { printf '%s/pkg' "$BACKUP_DIR"; }

pkg_snapshot() { # ficheiro
  case "$FAMILY" in
    debian)
      if have dpkg-query; then dpkg-query -W -f='${Package} ${Version}\n' 2>/dev/null | sort > "$1"
      else : > "$1"; fi;;
    rhel)
      if have rpm; then rpm -qa --qf '%{NAME} %{VERSION}-%{RELEASE}\n' 2>/dev/null | awk '$1 != "gpg-pubkey"' | sort > "$1"
      else : > "$1"; fi;;
    *) : > "$1";;
  esac
}

# "nome versao_anterior" dos pacotes que mudaram desde o snapshot
pkg_changed() { # dir
  local before cur
  before="$1/pkgs.before"
  [ -s "$before" ] || return 0
  cur="$(mktemp "${TMPDIR:-/tmp}/sshield-pkgs.XXXXXX")" || return 0
  pkg_snapshot "$cur"
  awk 'NR==FNR { old[$1]=$2; next }
       { if ($1 in old) { if (old[$1] != $2) print $1, old[$1]; delete old[$1] } }
       END { for (p in old) print p, old[p] }' "$before" "$cur"
  rm -f "$cur"
}

pkg_record() { # dir action
  local dir="$1" action="$2"
  mkdir -p "$dir" || return 1
  pkg_snapshot "$dir/pkgs.before" || true
  {
    printf 'action=%s\n' "$action"
    printf 'pkg=%s\n' "${PKG:-none}"
    printf 'date=%s\n' "$(date '+%Y-%m-%d %H:%M:%S')"
    printf 'distro=%s\n' "$DISTRO_ID"
    printf 'record=\n'
  } > "$dir/meta"
}

pkg_meta() { # dir chave
  [ -f "$1/meta" ] || return 1
  sed -n "s/^$2=//p" "$1/meta" | head -n1
}

pkg_meta_set() { # dir chave valor
  local tmp
  tmp="$(mktemp "${TMPDIR:-/tmp}/sshield-meta.XXXXXX")" || return 1
  awk -v k="$2" -v v="$3" 'BEGIN { d=0 }
    $0 ~ ("^" k "=") { print k "=" v; d=1; next }
    { print }
    END { if (!d) print k "=" v }' "$1/meta" > "$tmp" && mv "$tmp" "$1/meta"
}

pkg_last_txn() {
  { dnf -q history list 2>/dev/null || yum -q history list 2>/dev/null; } \
    | awk '$1 ~ /^[0-9]+$/ { print $1; exit }'
}

# Reverte uma operação registada (update = nada a fazer; upgrade/both = versões)
pkg_undo_dir() { # dir
  local dir="$1" action mgr record name ver quoted=""
  local -a pkgs=()
  [ -f "$dir/meta" ] || return 1
  action="$(pkg_meta "$dir" action)"
  mgr="$(pkg_meta "$dir" pkg)"
  record="$(pkg_meta "$dir" record)"
  case "$action" in
    update)
      log "undo de update: só o índice de pacotes tinha mudado"
      return 0;;
  esac
  if { [ "$mgr" = dnf ] || [ "$mgr" = yum ]; }; then
    [ -n "$record" ] || { log "sem id de history para reverter"; return 1; }
    sys "$mgr" -y history undo "$record"
    return
  fi
  while read -r name ver; do
    [ -n "${name:-}" ] || continue
    pkgs+=("$name=$ver")
  done < <(pkg_changed "$dir")
  if [ "$mgr" = apt ] && [ "${#pkgs[@]}" -gt 0 ]; then
    printf -v quoted '%q ' "${pkgs[@]}"
    sys_sh "DEBIAN_FRONTEND=noninteractive apt-get install -y -qq --allow-downgrades ${quoted% }" || return 1
  fi
  [ "${#pkgs[@]}" -gt 0 ] || log "nada a reverter (nenhum pacote mudou)"
  return 0
}

# -----------------------------------------------------------------------------
# Passos
# -----------------------------------------------------------------------------
step_backup() {
  ui_msgbox "$(t s_backup_title)" "$(t s_backup_what "$SSHD_CONFIG" "$DROPIN_DIR" "$DROPIN")"
  if ! preview_dropin "$(t s_backup_title)"; then return 1; fi
  if ! ensure_backup; then ui_msgbox "$(t s_backup_title)" "$(t s_backup_err)"; return 1; fi
  if ! dropin_init; then ui_msgbox "$(t s_backup_title)" "$(t s_backup_err)"; return 1; fi
  ui_msgbox "$(t s_backup_title)" "$(t s_backup_done "$BK_DIR" "$DROPIN")"
  return 0
}

step_port() {
  local socket_mode="no" newd snew="" guard_unit=""
  local -a pv=()
  ui_msgbox "$(t s_port_title)" "$(t s_port_what)"

  # Pré-visualização: drop-in, Include do sshd_config (se faltar) e override do socket.
  newd="$(dropin_with "Port" "$SSH_PORT")" || { ui_msgbox "$(t s_port_title)" "$(t s_port_err "$LOGFILE")"; return 1; }
  if is_socket_activated; then
    socket_mode="yes"
    snew="$(printf '[Socket]\n# SSHield: porta SSH\nListenStream=\nListenStream=%s\n' "$SSH_PORT")"
    pv+=("$SOCKET_CONF" "$snew")
  fi
  pv=("$DROPIN" "$newd" "${pv[@]}")
  if [ -f "$SSHD_CONFIG" ] && ! include_present; then
    pv=("$SSHD_CONFIG" "$(main_with_include)" "${pv[@]}")
  fi
  if ! preview_step "$(t s_port_title)" "${pv[@]}"; then return 1; fi

  ensure_backup || { ui_msgbox "$(t s_port_title)" "$(t s_port_err "$LOGFILE")"; return 1; }
  dropin_init || { ui_msgbox "$(t s_port_title)" "$(t s_port_err "$LOGFILE")"; return 1; }

  # firewall primeiro: nunca cortar a ligação
  if fw_active && ! fw_has_rule "$SSH_PORT"; then
    if ! fw_open "$SSH_PORT"; then
      log "abortado: $FIREWALL não aceitou abrir $SSH_PORT/tcp"
      ui_msgbox "$(t s_port_title)" "$(t s_port_err "$LOGFILE")"
      return 1
    fi
  fi

  # SELinux: a porta nova tem de estar etiquetada como ssh_port_t antes do Port
  if selinux_on; then
    if ! selinux_label_port "$SSH_PORT"; then
      if [ "$SELINUX" = Enforcing ]; then
        log "abortado: SELinux Enforcing e sem etiqueta ssh_port_t para $SSH_PORT"
        ui_msgbox "$(t s_port_title)" "$(t selinux_block "$SSH_PORT")"
        return 1
      fi
      log "aviso: sem etiqueta ssh_port_t para $SSH_PORT (SELinux $SELINUX); a continuar"
      ui_msgbox "$(t selinux_warn "$SSH_PORT" "$SELINUX")"
    fi
  fi

  # Guarda anti-lockout: a partir daqui a porta pode mudar debaixo dos pés.
  if ! guard_unit="$(guard_arm "$BK_DIR")"; then
    ui_msgbox "$(t s_guard_t)" "$(t s_guard_nosystemd)"
    return 1
  fi

  if ! file_set_key "$DROPIN" "Port" "$SSH_PORT"; then
    rollback_ssh "não escrevi $DROPIN" || true
    guard_cancel "$guard_unit"
    ui_msgbox "$(t s_port_title)" "$(t s_port_err "$LOGFILE")"
    return 1
  fi

  if [ "$socket_mode" = yes ]; then
    sys mkdir -p "$SOCKET_DIR" || true
    if ! put_file "$SOCKET_CONF" "[Socket]
# SSHield: porta SSH
ListenStream=
ListenStream=$SSH_PORT
"; then
      rollback_ssh "não escrevi $SOCKET_CONF" || true
      guard_cancel "$guard_unit"
      ui_msgbox "$(t s_port_title)" "$(t s_port_err "$LOGFILE")"
      return 1
    fi
    sys systemctl daemon-reload || true
  fi

  if ! commit_ssh "$(t s_port_title)"; then guard_cancel "$guard_unit"; return 1; fi

  # O sshd -T tem de mostrar a porta nova e o serviço tem de estar à escuta nela.
  # Em modo socket o Port do ficheiro é ignorado (conta o ListenStream), por isso
  # só se confere a escuta.
  if [ "$socket_mode" = yes ]; then
    if ! verify_effective "$(t s_port_title)" "$SSH_PORT"; then guard_cancel "$guard_unit"; return 1; fi
  else
    if ! verify_effective "$(t s_port_title)" "$SSH_PORT" "Port=$SSH_PORT"; then guard_cancel "$guard_unit"; return 1; fi
  fi

  local smsg
  if [ "$socket_mode" = yes ]; then smsg="$(t s_port_socket_yes)"; else smsg="$(t s_port_socket_no)"; fi
  ui_msgbox "$(t s_port_title)" "$(t s_port_done "$SSH_PORT" "$smsg" "$SSH_PORT" "$ADMIN_USER")"
  ui_msgbox "$(t s_guard_t)" "$(t s_guard_armed "$(( GUARD_SECS / 60 ))" "$BK_DIR")"
  if ui_yesno "$(t s_guard_t)" "$(t s_guard_q "$SSH_PORT")"; then
    guard_cancel "$guard_unit"
    ui_msgbox "$(t s_guard_t)" "$(t s_guard_cancelled)"
  else
    ui_msgbox "$(t s_guard_t)" "$(t s_guard_kept)"
  fi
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
  if ! preview_dropin "$(t s_root_title)" "PermitRootLogin" "no"; then return 1; fi
  ensure_backup || return 1
  if ! dropin_set "PermitRootLogin" "no"; then ui_msgbox "$(t s_root_title)" "$(t s_write_err "$LOGFILE")"; return 1; fi
  if ! check_conflicts "PermitRootLogin"; then ui_msgbox "$(t conflict_t)" "$(t conflict_keep)"; return 1; fi
  if ! verify_effective "$(t s_root_title)" "" "PermitRootLogin=no"; then return 1; fi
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
  if ! preview_dropin "$(t s_keys_title)" \
       "PasswordAuthentication" "no" "KbdInteractiveAuthentication" "no" \
       "ChallengeResponseAuthentication" "no" "PubkeyAuthentication" "yes"; then return 1; fi
  ensure_backup || return 1
  if ! dropin_set "PasswordAuthentication" "no"; then ui_msgbox "$(t s_keys_title)" "$(t s_write_err "$LOGFILE")"; return 1; fi
  if ! dropin_set "KbdInteractiveAuthentication" "no" \
    || ! dropin_set "ChallengeResponseAuthentication" "no" \
    || ! dropin_set "PubkeyAuthentication" "yes"; then
    ui_msgbox "$(t s_keys_title)" "$(t s_write_err "$LOGFILE")"
    return 1
  fi
  if ! check_conflicts "PasswordAuthentication"; then ui_msgbox "$(t conflict_t)" "$(t conflict_keep)"; return 1; fi
  if ! verify_effective "$(t s_keys_title)" "" \
       "PasswordAuthentication=no" "KbdInteractiveAuthentication=no" \
       "PubkeyAuthentication=yes"; then return 1; fi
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

  if fw_active; then
    note="$(fw_limit "$SSH_PORT")"
  else
    note="$(t s_validate_firewall_off)"
  fi

  if ! reload_ssh; then
    ui_msgbox "$(t s_restart_fail_t)" "$(t s_restart_fail_text "$LOGFILE" "$BK_DIR")"
    return 1
  fi
  # Confirma que o serviço ficou à escuta onde a configuração efetiva diz.
  if is_socket_activated; then
    if ! verify_effective "$(t s_validate_title)" "$SSH_PORT"; then return 1; fi
  else
    # Compara com a porta que o script pretende, não com a efetiva: ler a
    # efetiva e compará-la consigo própria nunca detetaria divergências.
    if ! verify_effective "$(t s_validate_title)" "$SSH_PORT" "Port=$SSH_PORT"; then return 1; fi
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

  if ! fw_active; then
    ui_msgbox "$(t s_close_title)" "$(t s_close_noufw)"
    return 0
  fi
  if ! ui_yesno "$(t confirm_t)" "$(t confirm_apply)"; then ui_msgbox "$(t confirm_t)" "$(t cancelled)"; return 1; fi

  ensure_backup || { ui_msgbox "$(t s_close_title)" "$(t s_backup_err)"; return 1; }
  local guard_unit
  if ! guard_unit="$(guard_arm "$BK_DIR")"; then
    ui_msgbox "$(t s_guard_t)" "$(t s_guard_nosystemd)"
    return 1
  fi
  fw_close 22
  ui_msgbox "$(t s_close_title)" "$(t s_close_done "$SSH_PORT")"
  ui_msgbox "$(t s_guard_t)" "$(t s_guard_armed "$(( GUARD_SECS / 60 ))" "$BK_DIR")"
  if ui_yesno "$(t s_guard_t)" "$(t s_guard_q "$SSH_PORT")"; then
    guard_cancel "$guard_unit"
    ui_msgbox "$(t s_guard_t)" "$(t s_guard_cancelled)"
  else
    ui_msgbox "$(t s_guard_t)" "$(t s_guard_kept)"
  fi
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
  local tool=""
  case "$FIREWALL" in
    ufw)
      if ! ufw_installed; then ui_msgbox "$(t ufw_title)" "$(t ufw_missing)"; return 1; fi
      tool="UFW";;
    firewalld)
      if ! have firewall-cmd; then ui_msgbox "$(t ufw_title)" "$(t fwd_missing)"; return 1; fi
      tool="firewalld";;
    *)
      ui_msgbox "$(t ufw_title)" "$(t fw_none)"
      return 1;;
  esac

  ui_msgbox "$(t ufw_title)" "$(t ufw_what "$tool" "$SSH_PORT")"
  if ! ui_yesno "$(t confirm_t)" "$(t confirm_apply)"; then ui_msgbox "$(t confirm_t)" "$(t cancelled)"; return 1; fi

  if [ "$tool" = UFW ]; then
    sys ufw allow "$SSH_PORT/tcp" || true
    sys ufw default deny incoming || true
    sys ufw default allow outgoing || true
    if ufw_active; then
      log "ufw já ativo"
    elif ui_yesno "$(t ufw_title)" "$(t ufw_enable_q)"; then
      sys ufw --force enable || true
    fi
  else
    sys firewall-cmd --permanent --add-port="$SSH_PORT/tcp" || true
    if [ "$SSH_PORT" = "22" ]; then sys firewall-cmd --permanent --add-service=ssh || true; fi
    if fw_active; then
      log "firewalld já ativo"
      sys firewall-cmd --reload || true
    elif ui_yesno "$(t ufw_title)" "$(t ufw_enable_q)"; then
      sys systemctl enable --now firewalld || true
      sys firewall-cmd --reload || true
    fi
  fi
  ui_msgbox "$(t ufw_title)" "$(t ufw_done "$tool" "$SSH_PORT")"$'\n\n'"$(t ufw_other_rules)"
  return 0
}

extra_selinux() {
  if ! selinux_on; then ui_msgbox "$(t fw_title)" "$(t selinux_absent "$SELINUX")"; return 0; fi
  ui_msgbox "$(t fw_title)" "$(t selinux_what "$SELINUX" "$SSH_PORT" "$SSH_PORT")"
  if ! ui_yesno "$(t confirm_t)" "$(t confirm_apply)"; then ui_msgbox "$(t confirm_t)" "$(t cancelled)"; return 1; fi
  if selinux_label_port "$SSH_PORT"; then
    ui_msgbox "$(t fw_title)" "$(t selinux_done "$SSH_PORT")"
    return 0
  fi
  ui_msgbox "$(t fw_title)" "$(t selinux_fail "$SSH_PORT" "$LOGFILE")"
  return 1
}

extra_fail2ban() {
  ui_msgbox "$(t f2b_title)" "$(t f2b_what "$SSH_PORT")"
  if ! ui_yesno "$(t confirm_t)" "$(t confirm_apply)"; then ui_msgbox "$(t confirm_t)" "$(t cancelled)"; return 1; fi
  if ! $DRY_RUN; then
    if ! have fail2ban-client; then
      pkg_refresh >/dev/null 2>&1 || true
      pkg_install fail2ban || true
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
  case "$FAMILY" in
    debian)
      ui_msgbox "$(t up_title)" "$(t up_what)"
      if ! ui_yesno "$(t confirm_t)" "$(t confirm_apply)"; then ui_msgbox "$(t confirm_t)" "$(t cancelled)"; return 1; fi
      if ! $DRY_RUN; then
        if ! dpkg -s unattended-upgrades >/dev/null 2>&1; then
          pkg_refresh >/dev/null 2>&1 || true
          pkg_install unattended-upgrades || true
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
      return 0;;
    rhel)
      local tool config
      if [ "$PKG" = dnf ]; then tool="dnf-automatic"; config=/etc/dnf/automatic.conf
      else tool="yum-cron"; config=/etc/yum/yum-cron.conf; fi
      ui_msgbox "$(t up_title)" "$(t up_what_rhel "$tool")"
      if ! ui_yesno "$(t confirm_t)" "$(t confirm_apply)"; then ui_msgbox "$(t confirm_t)" "$(t cancelled)"; return 1; fi
      pkg_install "$tool" || { ui_msgbox "$(t up_title)" "$(t up_fail)"; return 1; }
      if [ "$PKG" = dnf ]; then
        if [ -f "$config" ]; then
          sed -i 's/^apply_updates *=.*/apply_updates = yes/' "$config" 2>/dev/null || true
        fi
        sys systemctl enable --now dnf-automatic.timer || true
        if $DRY_RUN || systemctl is-enabled dnf-automatic.timer >/dev/null 2>&1; then
          ui_msgbox "$(t up_title)" "$(t up_done_rhel "$tool")"
          return 0
        fi
      else
        if [ -f "$config" ]; then
          sed -i 's/^apply_updates *=.*/apply_updates = yes/' "$config" 2>/dev/null || true
        else
          sys_sh "printf 'apply_updates = yes\\n' >> $config" || true
        fi
        sys systemctl enable --now yum-cron || true
        if $DRY_RUN || systemctl is-active yum-cron >/dev/null 2>&1; then
          ui_msgbox "$(t up_title)" "$(t up_done_rhel "$tool")"
          return 0
        fi
      fi
      ui_msgbox "$(t up_title)" "$(t up_fail)"
      return 1;;
    *)
      ui_msgbox "$(t up_title)" "$(t pk_nopkg)"
      return 1;;
  esac
}

pkg_action() { # update|upgrade|both
  local action="$1" dir rc=0 changed
  if [ -z "$PKG" ]; then ui_msgbox "$(t pk_title)" "$(t pk_nopkg)"; return 1; fi
  case "$action" in
    update) ui_msgbox "$(t pk_title)" "$(t pk_what_update)";;
    upgrade) ui_msgbox "$(t pk_title)" "$(t pk_what_upgrade)";;
    *) ui_msgbox "$(t pk_title)" "$(t pk_what_both)";;
  esac
  if ! ui_yesno "$(t confirm_t)" "$(t confirm_apply)"; then ui_msgbox "$(t confirm_t)" "$(t cancelled)"; return 1; fi

  dir="$(pkg_state_dir)/$(date '+%Y%m%d-%H%M%S')-$action"
  pkg_record "$dir" "$action" || log "não consegui criar $dir"
  case "$action" in
    update) pkg_refresh || rc=$?;;
    upgrade) pkg_upgrade_run || rc=$?;;
    both) pkg_refresh && pkg_upgrade_run || rc=$?;;
  esac

  if [ "$action" != "update" ] && { [ "$PKG" = dnf ] || [ "$PKG" = yum ]; }; then
    local txn=""
    if $DRY_RUN; then log "DRY-RUN: registaria o id de 'dnf history list'"
    else txn="$(pkg_last_txn)"; fi
    if [ -n "$txn" ] && [ -f "$dir/meta" ]; then pkg_meta_set "$dir" record "$txn" || true; fi
  fi

  changed="$(pkg_changed "$dir" 2>/dev/null | wc -l | tr -d ' ')"
  if [ "$rc" -ne 0 ]; then
    ui_msgbox "$(t pk_title)" "$(t pk_fail "$rc" "$LOGFILE")"
    return 1
  fi
  ui_msgbox "$(t pk_title)" "$(t pk_done "$(pkg_act_label "$action")" "$changed" "$dir")"
  return 0
}

pkg_undo_menu() {
  local d pick dir items=() count i
  shopt -s nullglob
  local dirs=("$(pkg_state_dir)"/*)
  shopt -u nullglob
  for ((i=${#dirs[@]}-1; i>=0; i--)); do
    d="${dirs[$i]}"
    [ -f "$d/meta" ] || continue
    count="$(pkg_changed "$d" 2>/dev/null | wc -l | tr -d ' ')"
    items+=("$(basename "$d")|$(pkg_act_label "$(pkg_meta "$d" action)") · $(pkg_meta "$d" date)|$(t pk_undo_item "$count")")
  done
  if [ "${#items[@]}" -eq 0 ]; then ui_msgbox "$(t pk_undo)" "$(t pk_undo_none)"; return 1; fi
  items+=("back|$(t e_back)|")
  pick="$(ui_menu "$(t pk_undo)" "$(t pk_undo_text)" "${items[@]}")" || return 0
  case "$pick" in back|"") return 0;; esac
  dir="$(pkg_state_dir)/$pick"
  ui_msgbox "$(t pk_undo)" "$(t pk_undo_what "$dir")"
  if ! ui_yesno "$(t confirm_t)" "$(t confirm_apply)"; then ui_msgbox "$(t confirm_t)" "$(t cancelled)"; return 1; fi
  if pkg_undo_dir "$dir"; then
    ui_msgbox "$(t pk_undo)" "$(t pk_undo_done)"
    return 0
  fi
  ui_msgbox "$(t pk_undo)" "$(t pk_undo_fail "$LOGFILE")"
  return 1
}

updates_menu() {
  while true; do
    local c
    c="$(ui_menu "$(t pk_title)" "$(t pk_label "$(pkg_label)" "$DISTRO_ID" "$DISTRO_VER")" \
      "update|$(t pk_update)|$(t pk_update_d)" \
      "upgrade|$(t pk_upgrade)|$(t pk_upgrade_d)" \
      "both|$(t pk_both)|$(t pk_both_d)" \
      "check|$(t pk_check)|$(t pk_check_d)" \
      "undo|$(t pk_undo)|$(t pk_undo_d)" \
      "back|$(t e_back)|")" || return 0
    case "$c" in
      update) pkg_action update;;
      upgrade) pkg_action upgrade;;
      both) pkg_action both;;
      check)
        if [ -z "$PKG" ]; then ui_msgbox "$(t pk_title)" "$(t pk_nopkg)"
        else
          pkg_has_updates
          case $? in
            0) ui_msgbox "$(t pk_title)" "$(t pk_avail)";;
            1) ui_msgbox "$(t pk_title)" "$(t pk_uptodate)";;
            *) ui_msgbox "$(t pk_title)" "$(t pk_check_sim)";;
          esac
        fi;;
      undo) pkg_undo_menu;;
      *) return 0;;
    esac
  done
}

extra_tuning() {
  ui_msgbox "$(t tune_title)" "$(t tune_what)"
  if ! preview_dropin "$(t tune_title)" \
       "MaxAuthTries" "3" "LoginGraceTime" "30" "X11Forwarding" "no" \
       "ClientAliveInterval" "300" "ClientAliveCountMax" "2"; then return 1; fi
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
  if ! verify_effective "$(t tune_title)" "" \
       "MaxAuthTries=3" "LoginGraceTime=30" "X11Forwarding=no" \
       "ClientAliveInterval=300" "ClientAliveCountMax=2"; then return 1; fi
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
  if ! preview_dropin "$(t allow_title)" "AllowUsers" "$users"; then return 1; fi
  ensure_backup || return 1
  if ! dropin_set "AllowUsers" "$users"; then ui_msgbox "$(t allow_title)" "$(t s_write_err "$LOGFILE")"; return 1; fi
  if ! commit_ssh "$(t allow_title)"; then return 1; fi
  if ! verify_effective "$(t allow_title)" "" \
       "AllowUsers=$(printf '%s' "$users" | tr -s ' ')"; then return 1; fi
  ui_msgbox "$(t allow_title)" "$(t allow_done "$users")"
  return 0
}

extras_menu() {
  while true; do
    local c
    local items=("pkg|$(t e_pkg)|$(t e_pkg_d)")
    case "$FIREWALL" in
      ufw|firewalld) items+=("fw|$(t e_ufw)|$(t e_ufw_d)");;
      *) [ "$FAMILY" != unknown ] && items+=("fw|$(t e_ufw)|$(t e_ufw_d)");;
    esac
    items+=("f2b|$(t e_fail2ban)|$(t e_fail2ban_d)")
    items+=("upd|$(t e_updates)|$(t e_updates_d)")
    items+=("tune|$(t e_tuning)|$(t e_tuning_d)")
    items+=("allow|$(t e_allow)|$(t e_allow_d)")
    if selinux_on; then items+=("selinux|$(t e_selinux)|$(t e_selinux_d)"); fi
    items+=("back|$(t e_back)|")
    c="$(ui_menu "$(t e_title)" "$(t e_text)" "${items[@]}")" || return 0
    case "$c" in
      pkg) updates_menu;;
      fw) extra_ufw;;
      f2b) extra_fail2ban;;
      upd) extra_updates;;
      tune) extra_tuning;;
      allow) extra_allow_users;;
      selinux) extra_selinux;;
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
  if ! pre="$(new_snapshot_dir pre-undo-)"; then ui_msgbox "$(t undo_title)" "$(t s_backup_err)"; return 1; fi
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

# -----------------------------------------------------------------------------
# Auditoria de escalada de privilégios (só leitura, sem exploração)
# Cobre os vetores de enumeração: sudo, SUID/SGID, cron/timers, capabilities,
# processos root e credenciais legíveis por outros.
# -----------------------------------------------------------------------------
ESC_LEVELS=(); ESC_TEXT=(); ESC_NBAD=0; ESC_NWARN=0

esc_reset() { ESC_IDS=(); ESC_LEVELS=(); ESC_TEXT=(); ESC_HINTS=(); ESC_NBAD=0; ESC_NWARN=0; }

# O id dá nome estável ao vector (sudo, suid, cron...), para o resumo poder
# agrupar resultados sem depender da ordem em que foram apanhados.
esc_add() { # id nível texto [dica]
  ESC_IDS+=("$1"); ESC_LEVELS+=("$2"); ESC_TEXT+=("$3"); ESC_HINTS+=("${4:-}")
  [ "$2" = bad ] && ESC_NBAD=$(( ESC_NBAD + 1 ))
  [ "$2" = warn ] && ESC_NWARN=$(( ESC_NWARN + 1 ))
  return 0
}

esc_level_of() { # id -> ok | warn | bad | vazio
  local i
  for i in "${!ESC_IDS[@]}"; do
    [ "${ESC_IDS[$i]}" = "$1" ] && { printf '%s' "${ESC_LEVELS[$i]}"; return 0; }
  done
}

esc_text_of() { # id -> texto do resultado
  local i
  for i in "${!ESC_IDS[@]}"; do
    [ "${ESC_IDS[$i]}" = "$1" ] && { printf '%s' "${ESC_TEXT[$i]}"; return 0; }
  done
}

esc_list() { # máximo itens... -> nomes curtos, sem repetir
  local max="$1" n=0 out="" it b extra=0 seen=" "
  shift
  for it in ${1+"$@"}; do
    b="${it##*/}"
    case "$seen" in *" $b "*) continue;; esac
    seen+="$b "
    if [ "$n" -ge "$max" ]; then extra=$(( extra + 1 )); continue; fi
    [ -n "$out" ] && out+=", "
    out+="$b"
    n=$(( n + 1 ))
  done
  [ "$extra" -gt 0 ] && out+=" +${extra}"
  printf '%s' "$out"
}

esc_writable() { # ficheiro -> 0 se outros podem escrever
  local m
  m="$(stat -c %a "$1" 2>/dev/null)" || return 1
  case "$m" in ''|*[!0-7]*) return 1;; esac
  [ $(( 8#$m & 0002 )) -ne 0 ]
}

esc_sudo() {
  local f line user cmds n_nopass=0 direct=0 read_any=0
  local -a np_users=()
  for f in /etc/sudoers /etc/sudoers.d/*; do
    [ -f "$f" ] || continue
    [ -r "$f" ] || continue
    read_any=1
    while IFS= read -r line; do
      case "$line" in ''|'#'*) continue;; esac
      case "$line" in
        *NOPASSWD*|*'!authenticate'*)
          n_nopass=$(( n_nopass + 1 ))
          user="${line%%[[:space:]]*}"
          np_users+=("$user")
          # só a parte dos comandos conta: o ALL=(ALL:ALL) é o runas
          case "$line" in
            *NOPASSWD:*)
              cmds="${line#*NOPASSWD:}"
              case "$cmds" in
                *ALL*) direct=$(( direct + 1 ));;
                */bash*|*/sh|*/sh[[:space:],]*|*/dash*|*/su|*/su[[:space:],]*|*/vi|*/vi[[:space:],]*|*/vim*|*/nano*|*/find*|*/awk*|*/gawk*|*/perl*|*/python*|*/ruby*|*/less*|*/more*|*/tee*|*/dd*|*/tar*|*/systemctl*|*/docker*|*/env*|*/gdb*|*/nmap*)
                  direct=$(( direct + 1 ));;
              esac;;
          esac;;
      esac
    done < "$f"
  done
  local who
  who="$(esc_list 3 ${np_users[@]+"${np_users[@]}"})"
  if [ "$read_any" = 0 ]; then esc_add sudo warn "$(t esc_sudo_unread)" "$(t hint_root)"
  elif [ "$direct" -gt 0 ]; then esc_add sudo bad "$(t esc_sudo_direct "$n_nopass" "$who")" "$(t hint_sudo)"
  elif [ "$n_nopass" -gt 0 ]; then esc_add sudo warn "$(t esc_sudo_nopasswd "$n_nopass" "$who")" "$(t hint_sudo)"
  else esc_add sudo ok "$(t esc_sudo_ok)"; fi
}

esc_pkg_owned() { # ficheiro -> 0 se algum gestor de pacotes o conhece
  local p a
  for p in "$1" "$(readlink -f "$1" 2>/dev/null)"; do
    [ -n "$p" ] || continue
    if have dpkg-query && dpkg-query -S "$p" >/dev/null 2>&1; then return 0; fi
    if have rpm && rpm -qf "$p" >/dev/null 2>&1; then return 0; fi
    # usrmerge: o dpkg guarda /bin e /sbin, o disco mostra /usr/bin e /usr/sbin
    case "$p" in
      /usr/bin/*) a="/bin/${p#/usr/bin/}";;
      /usr/sbin/*) a="/sbin/${p#/usr/sbin/}";;
      *) a="";;
    esac
    if [ -n "$a" ]; then
      if have dpkg-query && dpkg-query -S "$a" >/dev/null 2>&1; then return 0; fi
      if have rpm && rpm -qf "$a" >/dev/null 2>&1; then return 0; fi
    fi
  done
  have dpkg-query || have rpm || return 0 # sem gestor conhecido: não acusar
  return 1
}

esc_suid() {
  local f b total=0
  local -a bad=() odd=()
  while IFS= read -r f; do
    [ -n "$f" ] || continue
    total=$(( total + 1 ))
    b="${f##*/}"
    # binários SUID/SGID que dão shell ou executam comandos: abusáveis direto
    case "$b" in
      bash|sh|dash|zsh|ksh|csh|tcsh|rbash|busybox|find|vim*|vi|nano|emacs*|python*|perl*|ruby*|php*|node|awk|gawk|mawk|less|more|tar|cp|mv|tee|dd|env|systemctl|docker|podman|gdb|nmap|socat|nc|ncat|netcat|strace|ltrace|ed|make|git|rsync)
        bad+=("$f"); continue;;
    esac
    # fora dos caminhos da distro, gravável por outros ou sem pacote: assinalar
    case "$f" in /usr/local/*) bad+=("$f"); continue;; esac
    if esc_writable "$f"; then bad+=("$f")
    elif ! esc_pkg_owned "$f"; then odd+=("$f"); fi
  done < <(find /bin /sbin /usr/bin /usr/sbin /usr/local/bin /usr/local/sbin \
             -xdev -type f \( -perm -4000 -o -perm -2000 \) 2>/dev/null)
  if [ "${#bad[@]}" -gt 0 ]; then esc_add suid bad "$(t esc_suid_bad "$(esc_list 3 "${bad[@]}")")" "$(t hint_suid)"
  elif [ "${#odd[@]}" -gt 0 ]; then esc_add suid warn "$(t esc_suid_odd "$(esc_list 3 "${odd[@]}")")" "$(t hint_suid)"
  else esc_add suid ok "$(t esc_suid_ok "$total")"; fi
}

ESC_CRON_HITS=()

esc_cron_path() { # caminho referenciado por um crontab
  local p="$1" x
  [ -n "$p" ] || return 0
  case "$p" in /*) ;; *) return 0;; esac
  [ -f "$p" ] || return 0
  if esc_writable "$p"; then :; else
    case "$p" in /tmp/*|/var/tmp/*|/dev/shm/*|/home/*) ;; *) return 0;; esac
  fi
  for x in ${ESC_CRON_HITS[@]+"${ESC_CRON_HITS[@]}"}; do [ "$x" = "$p" ] && return 0; done
  ESC_CRON_HITS+=("$p")
}

esc_cron() {
  local f line p hadf
  local -a hits=()
  ESC_CRON_HITS=()
  # ficheiros de cron/timers graváveis por qualquer utilizador
  while IFS= read -r f; do
    [ -n "$f" ] && hits+=("$f")
  done < <(find /etc/cron.d /etc/cron.hourly /etc/cron.daily /etc/cron.weekly \
             /etc/cron.monthly /etc/systemd/system /etc/crontab -maxdepth 3 -type f -perm -0002 2>/dev/null)
  # scripts chamados pelos crontabs: caminho gravável ou fora de /usr,/etc
  for f in /etc/crontab /etc/cron.d/*; do
    [ -f "$f" ] || continue
    while IFS= read -r line; do
      case "$line" in ''|'#'*|*=*) continue;; esac
      hadf=0
      case "$-" in *f*) hadf=1;; esac
      set -f
      # shellcheck disable=SC2086
      set -- $line
      [ "$hadf" = 1 ] || set +f
      case "${1:-}" in
        @*) [ "$#" -ge 3 ] && p="$3" || continue;;
        *) [ "$#" -ge 7 ] && p="$7" || continue;;
      esac
      esc_cron_path "$p"
    done < "$f"
  done
  for p in ${ESC_CRON_HITS[@]+"${ESC_CRON_HITS[@]}"}; do hits+=("$p"); done
  if [ "${#hits[@]}" -gt 0 ]; then esc_add cron bad "$(t esc_cron_bad "$(esc_list 3 "${hits[@]}")")" "$(t hint_cron)"
  else esc_add cron ok "$(t esc_cron_ok)"; fi
}

esc_caps() {
  local line
  local -a hits=()
  if ! have getcap; then esc_add caps warn "$(t esc_caps_nogetc)" "$(t hint_getcap)"; return 0; fi
  while IFS= read -r line; do
    case "$line" in
      *cap_setuid*|*cap_setgid*|*cap_sys_admin*|*cap_dac_read_search*|*cap_sys_ptrace*|*cap_sys_module*|*cap_bpf*|*cap_setfcap*)
        hits+=("${line%% *}");;
    esac
  done < <(getcap -r /usr/bin /usr/sbin /usr/local/bin /usr/local/sbin /bin /sbin /opt 2>/dev/null)
  if [ "${#hits[@]}" -gt 0 ]; then esc_add caps bad "$(t esc_caps_bad "$(esc_list 3 "${hits[@]}")")" "$(t hint_caps)"
  else esc_add caps ok "$(t esc_caps_ok)"; fi
}

# Parâmetros de /proc/sys legíveis por qualquer utilizador. São o complemento
# do resto da auditoria: não impedem a escalada, mas tiram-lhe ferramentas.
esc_sys_get() { # kernel.kptr_restrict -> valor, ou falha se não existir
  local f="/proc/sys/${1//./\/}"
  [ -r "$f" ] || return 1
  tr -d '\n' < "$f" 2>/dev/null
}

esc_sysctl() {
  local kv k need v
  local -a weak=() seen=()
  # valor mínimo considerado endurecido para cada parâmetro
  for kv in kernel.kptr_restrict:1 kernel.dmesg_restrict:1 \
            kernel.perf_event_paranoid:2 kernel.yama.ptrace_scope:1 \
            fs.protected_symlinks:1; do
    k="${kv%%:*}"; need="${kv##*:}"
    v="$(esc_sys_get "$k")" || continue
    case "$v" in ''|*[!0-9-]*) continue;; esac
    seen+=("${k##*.}")
    [ "$v" -lt "$need" ] && weak+=("$k=$v")
  done
  # Nenhum parâmetro legível (kernel antigo, /proc/sys fechado): não inventar
  # um resultado que não foi observado.
  if [ "${#seen[@]}" -eq 0 ]; then return 0; fi
  if [ "${#weak[@]}" -gt 0 ]; then
    esc_add sysctl warn "$(t esc_sys_bad "$(esc_list 5 "${weak[@]}")")" "$(t hint_cmd "$(t hint_sys)")"
  else
    esc_add sysctl ok "$(t esc_sys_ok "$(esc_list 5 "${seen[@]}")")"
  fi
}

esc_procs() {
  local d pid exe uid k v seen_procs=" "
  local -a hits=()
  for d in /proc/[0-9]*; do
    [ -r "$d/status" ] || continue
    exe="$(readlink "$d/exe" 2>/dev/null)" || continue
    case "$exe" in ''|*' (deleted)') continue;; esac
    uid=""
    while read -r k v _; do
      [ "$k" = "Uid:" ] && { uid="$v"; break; }
    done < "$d/status"
    [ "$uid" = "0" ] || continue
    case "$seen_procs" in *" $exe "*) continue;; esac
    case "$exe" in
      /tmp/*|/var/tmp/*|/dev/shm/*|/home/*) ;;
      *) esc_writable "$exe" || continue;;
    esac
    seen_procs+="$exe "
    hits+=("$exe")
  done
  if [ "${#hits[@]}" -gt 0 ]; then esc_add procs bad "$(t esc_proc_bad "$(esc_list 3 "${hits[@]}")")" "$(t hint_proc)"
  else esc_add procs ok "$(t esc_proc_ok)"; fi
}

esc_creds() {
  local perm f
  local -a bad=() bak=()
  perm="$(stat -c %a /etc/shadow 2>/dev/null)"
  case "$perm" in
    ''|600|640|660|000) ;;
    *) bad+=("/etc/shadow ($perm)");;
  esac
  while IFS= read -r f; do
    [ -n "$f" ] && bad+=("$f")
  done < <(find /etc/ssh -maxdepth 1 -type f -name 'ssh_host_*_key' -perm -0004 2>/dev/null)
  while IFS= read -r f; do
    [ -n "$f" ] && bad+=("$f")
  done < <(find /etc /root /home -maxdepth 4 -type f \
             \( -name 'id_rsa' -o -name 'id_ed25519' -o -name 'id_ecdsa' \
                -o -name 'id_dsa' -o -name '*credential*' -o -name '*secret*' \) \
             -perm -0004 ! -path '/etc/ssl/*' 2>/dev/null)
  # chaves em .pem/.key só contam se forem privadas (as CAs públicas são legíveis)
  while IFS= read -r f; do
    [ -n "$f" ] || continue
    grep -q 'PRIVATE KEY' "$f" 2>/dev/null && bad+=("$f")
  done < <(find /etc /root /home -maxdepth 4 -type f \
             \( -name '*.pem' -o -name '*.key' \) -perm -0004 \
             ! -path '/etc/ssl/*' 2>/dev/null)
  # backups só contam se o nome indicar conteúdo sensível
  while IFS= read -r f; do
    [ -n "$f" ] || continue
    case "${f##*/}" in
      *passw*|*shadow*|*key*|*secret*|*cred*|*token*|*sudoers*) bak+=("$f");;
    esac
  done < <(find /etc /root /home -maxdepth 4 -type f \
             \( -name '*.bak' -o -name '*.old' -o -name '*.orig' -o -name '*~' \) \
             -perm -0004 ! -path '/etc/ssl/*' 2>/dev/null)
  if [ "${#bad[@]}" -gt 0 ]; then esc_add creds bad "$(t esc_cred_bad "$(esc_list 3 "${bad[@]}")")" "$(t hint_cred)"
  else esc_add creds ok "$(t esc_cred_ok)"; fi
  if [ "${#bak[@]}" -gt 0 ]; then esc_add creds warn "$(t esc_cred_bak "$(esc_list 3 "${bak[@]}")")" "$(t hint_cred_bak)"; fi
  return 0
}

esc_audit() {
  esc_reset
  [ "$(id -u)" -eq 0 ] || esc_add partial warn "$(t esc_noroot)" "$(t hint_root)"
  esc_sudo
  esc_suid
  esc_cron
  esc_caps
  esc_sysctl
  esc_procs
  esc_creds
  return 0
}

# Resumo: o que cada vector procura e como está agora, numa linha por vector.
esc_recap() {
  local id lvl mark txt name desc out="" n_ok=0 n_warn=0 n_bad=0
  esc_audit
  for id in sudo suid cron caps procs creds sysctl; do
    lvl="$(esc_level_of "$id")"
    case "$lvl" in
      ok) mark="✅"; n_ok=$((n_ok + 1)) ;;
      warn) mark="⚠️"; n_warn=$((n_warn + 1)) ;;
      bad) mark="❌"; n_bad=$((n_bad + 1)) ;;
      *) mark="·" ;;
    esac
    name="$(t "v_$id")"; desc="$(t "v_${id}_d")"
    # separador fixo: %-Ns conta bytes e desalinha com acentos
    out+="$mark $name · $desc"$'\n'
    txt="$(esc_text_of "$id")"
    [ -n "$txt" ] && out+="   $txt"$'\n'
  done
  out+=$'\n'"$(printf '✅ %s   ⚠️ %s   ❌ %s' "$n_ok" "$n_warn" "$n_bad")"$'\n'
  [ "$(id -u)" -eq 0 ] || out+="$(t v_footer)"$'\n'
  if [ "$UI" = "text" ]; then
    printf '\n'
    ui_rule "$(t v_title)"
    printf '%s\n' "$out"
  else
    ui_textbox "$(t v_title)" "$out"
  fi
  return 0
}

st_ok()   { REPORT+="${MARK_OK} $1"$'\n'; N_OK=$((N_OK + 1)); }
# A dica (2.o argumento) fica indentada por baixo da linha, para se ver a que
# controlo pertence.
st_hint() { [ -n "${1:-}" ] && REPORT+="      $1"$'\n'; return 0; }
st_bad()  { REPORT+="${MARK_NO} $1"$'\n'; st_hint "${2:-}"; N_BAD=$((N_BAD + 1)); }
st_warn() { REPORT+="${MARK_WARN} $1"$'\n'; st_hint "${2:-}"; N_WARN=$((N_WARN + 1)); }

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

  local dl
  dl="$(t st_distro "$DISTRO_NAME" "$(pkg_label)" "$(firewall_label)" "$SELINUX")"
  if [ "$FAMILY" = unknown ]; then st_bad "$dl" "$(t hint_cmd "$(t hint_unsup)")"; else st_ok "$dl"; fi

  if [ "$noroot" = 1 ]; then st_warn "$(t st_noroot "$(basename "$DROPIN")")" "$(t hint_root)"
  elif [ -f "$DROPIN" ]; then st_ok "$(t st_dropin)"
  else st_bad "$(t st_dropin)" "$(t hint_menu "$(t m_backup)")"; fi

  if [ "$noroot" = 1 ]; then st_warn "$(t st_noroot Port)" "$(t hint_root)"; else
    v="$(effective Port)"
    if [ "$v" = "$SSH_PORT" ]; then st_ok "$(t st_port "$v")"
    else st_bad "$(t st_port_bad "${v:-22}" "$SSH_PORT")" "$(t hint_menu "$(t m_port)")"; fi
  fi

  if [ "$noroot" = 1 ]; then st_warn "$(t st_noroot PermitRootLogin)" "$(t hint_root)"; else
    v="$(effective PermitRootLogin)"
    case "$v" in no|prohibit-password|without-password) st_ok "$(t st_root)";; *) st_bad "$(t st_root_bad "${v:-yes}")" "$(t hint_menu "$(t m_root)")";; esac
  fi

  if [ "$noroot" = 1 ]; then st_warn "$(t st_noroot PasswordAuthentication)" "$(t hint_root)"; else
    v="$(effective PasswordAuthentication)"
    if [ "$v" = "no" ]; then st_ok "$(t st_pass)"; else st_bad "$(t st_pass_bad "${v:-yes}")" "$(t hint_menu "$(t m_keys)")"; fi
  fi

  if [ "$noroot" = 1 ]; then st_warn "$(t st_noroot KbdInteractiveAuthentication)" "$(t hint_root)"; else
    v="$(effective KbdInteractiveAuthentication)"
    if [ "$v" = "no" ]; then st_ok "$(t st_kbd)"; else st_warn "$(t st_kbd_bad "${v:-?}")" "$(t hint_menu "$(t m_keys)")"; fi
  fi

  if [ "$noroot" = 1 ]; then st_warn "$(t st_noroot PubkeyAuthentication)" "$(t hint_root)"; else
    v="$(effective PubkeyAuthentication)"
    if [ "$v" = "no" ]; then st_bad "$(t st_pubkey_bad)" "$(t hint_menu "$(t m_keys)")"; else st_ok "$(t st_pubkey)"; fi
  fi

  if [ "$uid" -ne 0 ]; then st_warn "$(t st_syntax_noroot)" "$(t hint_root)"; else
    local out rc=0
    out="$(sshd_test)" || rc=$?
    if [ "$rc" -eq 0 ]; then st_ok "$(t st_syntax)"; else st_bad "$(t st_syntax_bad)" "$(t hint_cmd "$(t hint_syntax)")"; fi
  fi

  local fwl
  fwl="$(firewall_label)"
  if fw_active; then
    if fw_has_rule "$SSH_PORT"; then st_ok "$(t st_fw "$fwl" "$SSH_PORT")"; else st_warn "$(t st_fw_partial "$fwl" "$SSH_PORT")" "$(t hint_sub "$(t m_extras)" "$(t e_ufw)")"; fi
  else
    st_warn "$(t st_fw_off "$fwl")" "$(t hint_sub "$(t m_extras)" "$(t e_ufw)")"
  fi

  if selinux_on; then
    if selinux_has_port "$SSH_PORT"; then st_ok "$(t st_selinux_enf "$SSH_PORT")"
    elif [ "$SELINUX" = Enforcing ]; then st_bad "$(t st_selinux_bad "$SSH_PORT")" "$(t hint_sub "$(t m_extras)" "$(t e_selinux)")"
    else st_warn "$(t st_selinux_bad "$SSH_PORT")" "$(t hint_sub "$(t m_extras)" "$(t e_selinux)")"; fi
  fi

  if $DRY_RUN; then
    st_warn "$(t st_f2b_bad)"
    st_warn "$(t st_up_bad)"
    st_ok "$(t st_socket_off)"
  else
    if have fail2ban-client && systemctl is-active fail2ban >/dev/null 2>&1; then st_ok "$(t st_f2b)"; else st_warn "$(t st_f2b_bad)" "$(t hint_sub "$(t m_extras)" "$(t e_fail2ban)")"; fi
    case "$FAMILY" in
      debian)
        if dpkg -s unattended-upgrades >/dev/null 2>&1; then st_ok "$(t st_up)"; else st_warn "$(t st_up_bad)" "$(t hint_sub "$(t m_extras)" "$(t e_updates)")"; fi;;
      rhel)
        if [ "$PKG" = yum ]; then
          if systemctl is-active yum-cron >/dev/null 2>&1; then st_ok "$(t st_up_rhel yum-cron)"; else st_warn "$(t st_up_bad)" "$(t hint_sub "$(t m_extras)" "$(t e_updates)")"; fi
        else
          if systemctl is-enabled dnf-automatic.timer >/dev/null 2>&1; then st_ok "$(t st_up_rhel dnf-automatic.timer)"; else st_warn "$(t st_up_bad)" "$(t hint_sub "$(t m_extras)" "$(t e_updates)")"; fi
        fi;;
      *) st_warn "$(t st_up_bad)" "$(t hint_sub "$(t m_extras)" "$(t e_updates)")";;
    esac
    if is_socket_activated; then
      if [ -f "$SOCKET_CONF" ]; then st_ok "$(t st_socket "$SSH_PORT")"; else st_bad "$(t st_socket_bad)" "$(t hint_menu "$(t m_port)")"; fi
    fi
  fi

  if user_has_key "$ADMIN_USER"; then st_ok "$(t st_key "$ADMIN_USER")"; else st_warn "$(t st_key_bad "$ADMIN_USER")" "$(t hint_menu "$(t m_keys)")"; fi

  # Vetores de escalada (só leitura): sudo, SUID/SGID, cron, capabilities,
  # processos root e credenciais.
  esc_audit
  local i
  for i in "${!ESC_LEVELS[@]}"; do
    case "${ESC_LEVELS[$i]}" in
      ok) st_ok "${ESC_TEXT[$i]}";;
      warn) st_warn "${ESC_TEXT[$i]}" "${ESC_HINTS[$i]:-}";;
      *) st_bad "${ESC_TEXT[$i]}" "${ESC_HINTS[$i]:-}";;
    esac
  done

  N_TOTAL=$((N_OK + N_BAD + N_WARN))
}

status_mode() { # 0 = sem falhas, 1 = falhas, 3 = não concluído (sem root)
  MARK_OK="✅"; MARK_NO="❌"; MARK_WARN="⚠️"
  # sem subshell: os contadores têm de chegar à decisão do código de saída
  status_build
  local out partial=0
  # Sem root só parte da configuração é legível: devolver 0 diria a um
  # cron/CI que está tudo bem quando nada foi verificado.
  if [ "${STATUS_NOROOT:-0}" = "1" ] || [ "$(id -u)" -ne 0 ]; then partial=1; fi
  if [ "$partial" = 1 ]; then
    out="$REPORT"$'\n'"$(t st_summary_partial "$N_TOTAL" "$N_OK" "$N_BAD" "$N_WARN")"$'\n\n'
    out+="$(t st_noroot_hint "$SELF_ABS")"$'\n'
  else
    out="$REPORT"$'\n'"$(t st_summary "$N_TOTAL" "$N_OK" "$N_BAD" "$N_WARN")"$'\n\n'
    out+="$(if [ "$N_BAD" -eq 0 ]; then t st_all_ok; else t st_fix; fi)"$'\n'
  fi
  if [ "$UI" = "text" ]; then
    printf '\n%s== %s ==%s\n%s' "$UI_H" "$(t st_title "$VERSION")" "$UI_0" "$out"
    printf '%s\n' "$(t log_note "$LOGFILE")"
  else
    ui_textbox "$(t st_title "$VERSION")" "$out"
  fi
  if [ "$N_BAD" -gt 0 ]; then return 1; fi
  if [ "$partial" = 1 ]; then return 3; fi
  return 0
}

# -----------------------------------------------------------------------------
# Monitor — dashboard de só leitura (CPU, memória, disco, rede, processos)
#   sshield.sh --monitor      (não precisa de root, não altera nada)
# -----------------------------------------------------------------------------
_msg mon_hist "histórico" "history" \
  "historique" "historial"
_msg mon_cores "núcleos" "cores" \
  "cœurs" "núcleos"
_msg mon_name "SSHield %s monitor" "SSHield %s monitor" \
  "Moniteur SSHield %s" "Monitor SSHield %s"
_msg mon_up "up" "up" \
  "depuis" "activo"
_msg mon_load "load" "load" \
  "charge" "carga"
_msg mon_threads "threads" "threads" \
  "threads" "hilos"
_msg mon_total "total" "total" \
  "total" "total"
_msg mon_user "USER" "USER" \
  "UTILISATEUR" "USUARIO"
_msg mon_comm "COMMAND" "COMMAND" \
  "COMMANDE" "COMANDO"
_msg mon_procs "PROCESSOS · por CPU" "PROCESSES · by CPU" \
  "PROCESSUS · par CPU" "PROCESOS · por CPU"
_msg mon_idle "sem operações do SSHield a correr" "no SSHield work running" \
  "aucun travail SSHield en cours" "ninguna tarea de SSHield en marcha"
_msg mon_hint "q sair    + / - intervalo (%ss)    r limpar histórico" \
  "q quit    + / - refresh (%ss)    r reset history" \
  "q quitter    + / - rafraîchir (%ss)    r réinitialiser l'historique" "q salir    + / - refrescar (%ss)    r borrar el historial"
_msg mon_act_label "ATIVO" "ACTIVE" \
  "ACTIF" "ACTIVO"
_msg mon_missing "O monitor precisa de /proc. Corre num Linux com um terminal." \
  "The monitor needs /proc. Run it on Linux, in a terminal." \
  "Le moniteur a besoin de /proc. Lancez-le sous Linux, dans un terminal." "El monitor necesita /proc. Ejecútalo en Linux, en un terminal."
_msg menu_monitor "Monitor: ./sshield.sh --monitor (noutro terminal)" \
  "Monitor: ./sshield.sh --monitor (other terminal)" \
  "Moniteur : ./sshield.sh --monitor (autre terminal)" "Monitor: ./sshield.sh --monitor (otro terminal)"

MON_INTERVAL_MIN=1
MON_INTERVAL_MAX=30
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
MON_ROWS=()
declare -a MON_HIST=() MON_CORE_PCT=() MON_CORE_T=() MON_CORE_I=()
declare -A MON_UPREV=() MON_UNAME=() MON_COMM=() MON_PCPU=() MON_CHILD=()
declare -a MON_SSHIELD=()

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
  [ "$MON_INTERVAL" -ge "$MON_INTERVAL_MIN" ] || MON_INTERVAL=$MON_INTERVAL_MIN
  [ "$MON_INTERVAL" -le "$MON_INTERVAL_MAX" ] || MON_INTERVAL=$MON_INTERVAL_MAX
  local u _x uid _r
  if [ -r /etc/passwd ]; then
    while IFS=: read -r u _x uid _r; do
      [ -n "$u" ] && MON_UNAME["$uid"]="$u"
    done < /etc/passwd
  fi
  MON_ESC_ITER=""
  MON_ESC_NBAD=0
  MON_ESC_NWARN=0
  MON_ESC_READY=0
  MON_ESC_PID=""
  MON_ESC_NEXT=0
  MON_ESC_TTL=60
  # A auditoria demora segundos (find /proc e dpkg -S): nunca no ciclo de
  # desenho. Corre num subshell e deixa o resultado neste diretório privado.
  MON_ESC_DIR="$(mktemp -d 2>/dev/null)" || MON_ESC_DIR=""
  MON_ESC_CACHE="$MON_ESC_DIR/esc"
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
  [ "$MON_UTF" = "1" ] || g=(. : - '=' + '*' '#' '%')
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
  local fs total used avail
  if df -P / >/dev/null 2>&1; then
    while read -r fs total used avail _ _; do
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

mon_escalation_pick() { # preenche MON_ESC_ITER a partir das arrays ESC_*
  local i
  MON_ESC_ITER=""
  for i in "${!ESC_LEVELS[@]}"; do
    if [ "${ESC_LEVELS[$i]}" = bad ]; then MON_ESC_ITER="${ESC_TEXT[$i]}"; break; fi
  done
  if [ -z "$MON_ESC_ITER" ]; then
    for i in "${!ESC_LEVELS[@]}"; do
      if [ "${ESC_LEVELS[$i]}" = warn ]; then MON_ESC_ITER="${ESC_TEXT[$i]}"; break; fi
    done
  fi
  [ -n "$MON_ESC_ITER" ] || MON_ESC_ITER="$(t mon_esc_ok)"
}

mon_escalation() { # síncrono, só para o modo sem TTY
  esc_audit
  MON_ESC_NBAD=$ESC_NBAD; MON_ESC_NWARN=$ESC_NWARN
  MON_ESC_READY=1
  mon_escalation_pick
}

mon_escalation_read() { # resultado já pronto, escrito pelo subshell
  local bad warn iter
  [ -r "$MON_ESC_CACHE" ] || return 1
  { IFS= read -r bad; IFS= read -r warn; IFS= read -r iter; } < "$MON_ESC_CACHE" || return 1
  case "$bad" in ''|*[!0-9]*) return 1;; esac
  case "$warn" in ''|*[!0-9]*) return 1;; esac
  MON_ESC_NBAD=$bad; MON_ESC_NWARN=$warn; MON_ESC_ITER=$iter; MON_ESC_READY=1
  return 0
}

mon_escalation_start() { # esc_audit em segundo plano; cache escrito de forma atómica
  [ -n "$MON_ESC_DIR" ] || return 1
  (
    esc_audit
    mon_escalation_pick
    printf '%s\n%s\n%s\n' "$ESC_NBAD" "$ESC_NWARN" "$MON_ESC_ITER" > "$MON_ESC_CACHE.$$" &&
      mv -f "$MON_ESC_CACHE.$$" "$MON_ESC_CACHE"
  ) >/dev/null 2>&1 </dev/null &
  MON_ESC_PID=$!
}

mon_escalation_tick() { # a cada amostra: lança ou recolhe o resultado, nunca espera
  local now
  now="$(date +%s)"
  if [ -n "${MON_ESC_PID:-}" ]; then
    kill -0 "$MON_ESC_PID" 2>/dev/null && return 0
    wait "$MON_ESC_PID" 2>/dev/null || true
    MON_ESC_PID=""
    mon_escalation_read || true
    MON_ESC_NEXT=$(( now + MON_ESC_TTL ))
    return 0
  fi
  if [ "${MON_ESC_NEXT:-0}" -le "$now" ]; then
    mon_escalation_start && MON_ESC_NEXT=$(( now + MON_ESC_TTL ))
  fi
}

mon_escalation_stop() {
  if [ -n "${MON_ESC_PID:-}" ]; then
    kill "$MON_ESC_PID" 2>/dev/null
    wait "$MON_ESC_PID" 2>/dev/null || true
    MON_ESC_PID=""
  fi
  if [ -n "${MON_ESC_DIR:-}" ] && [ -d "$MON_ESC_DIR" ]; then
    rm -rf "$MON_ESC_DIR"
  fi
  MON_ESC_DIR=""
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
  # A auditoria demora segundos (medido: ~3,7 s): nunca dentro do desenho. Sem
  # TTY corre uma vez, em série; no dashboard corre em segundo plano e o frame
  # só lê o resultado quando ele aparece.
  if [ "${MON_SYNC_AUDIT:-0}" = 1 ]; then
    [ "${MON_ESC_READY:-0}" = 1 ] || mon_escalation
  else
    mon_escalation_tick
  fi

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

  L+=("  ${MON_CB}$(t mon_name "$VERSION")${MON_C0}  ${MON_CDIM}${host}${MON_C0} · ${now} · $(t mon_up) $(mon_uptime_h "${MON_UP:-0}") · $(t mon_load) ${MON_L1} ${MON_L2} ${MON_L3}")
  mon_rule "" "$w"; L+=("$MON_RULE")

  mon_bar "$MON_CPU" "$barw"
  L+=("  ${MON_CCY}CPU${MON_C0}  ${MON_BAR} ${MON_CB}$(printf '%3s' "$MON_CPU")%${MON_C0}   ${MON_NCORES} ${MON_CDIM}$(t mon_threads)${MON_C0}")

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
  L+=("  ${MON_CB}$(t mon_procs)${MON_C0} ${MON_CDIM}· ${MON_COUNT} $(t mon_total)${MON_C0}")
  L+=("  ${MON_CDIM}$(printf '%6s %-11s %5s %5s  %s' PID "$(t mon_user)" CPU% MEM% "$(t mon_comm)")${MON_C0}")

  local maxrows=$(( h - 18 ))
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
      L+=("  ${MON_CDIM}$(printf '%6s' "$pid")${MON_C0} $(printf '%-11s' "${user:0:10}") ${cu}$(printf '%5s' "$cpu")${MON_C0} $(printf '%5s' "$mem")  ${cu}${MON_CUT}${MON_C0}")
    done < <(printf '%s\n' ${MON_ROWS[@]+"${MON_ROWS[@]}"} | sort -t'|' -k1,1nr -k2,2n | head -n "$maxrows")
  else
    L+=("  ${MON_CDIM}—${MON_C0}")
  fi

  mon_rule "" "$w"; L+=("$MON_RULE")
  mon_cut "$MON_ACT" "$(( w - 12 ))"
  L+=("  ${MON_CCY}$(t mon_act_label)${MON_C0}  ${MON_CUT}")

  mon_rule "" "$w"; L+=("$MON_RULE")
  if [ "${MON_ESC_READY:-0}" != 1 ]; then
    L+=("  ${MON_CCY}$(t mon_esc_label)${MON_C0}  ${MON_CDIM}${MON_ESC_ITER:-$(t mon_esc_pending)}${MON_C0}")
  elif [ "${MON_ESC_NBAD:-0}" -gt 0 ]; then
    mon_cut "${MON_ESC_ITER:-}" "$(( w - 34 ))"
    L+=("  ${MON_CCY}$(t mon_esc_label)${MON_C0}  ${MON_CR}$(t mon_esc_crit "$MON_ESC_NBAD")${MON_C0}  ${MON_CDIM}${MON_CUT}${MON_C0}")
  elif [ "${MON_ESC_NWARN:-0}" -gt 0 ]; then
    mon_cut "${MON_ESC_ITER:-}" "$(( w - 34 ))"
    L+=("  ${MON_CCY}$(t mon_esc_label)${MON_C0}  ${MON_CY}$(t mon_esc_warn "$MON_ESC_NWARN")${MON_C0}  ${MON_CDIM}${MON_CUT}${MON_C0}")
  else
    L+=("  ${MON_CCY}$(t mon_esc_label)${MON_C0}  ${MON_CG}$(t mon_esc_ok)${MON_C0}")
  fi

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
  MON_SYNC_AUDIT=1
  mon_init
  mon_sample
  if [ -d "$MON_PROC_ROOT" ]; then sleep 1; mon_sample; fi
  mon_frame 100 40
  printf '%s' "$MON_FRAME" | sed "s/$(printf '\033')\[[0-9;?]*[a-zA-Z]//g"
  mon_escalation_stop
}

mon_enter() { printf '\033[?1049h\033[?25l\033[2J'; }
mon_leave() { printf '\033[?25h\033[?1049l'; }

mon_run() {
  if [ ! -d "$MON_PROC_ROOT" ]; then
    printf '%s\n' "$(t mon_missing)" >&2
    return 1
  fi
  if [ ! -t 0 ] || [ ! -t 1 ]; then mon_once; return 0; fi
  MON_SYNC_AUDIT=0
  trap 'mon_escalation_stop; mon_leave; exit 0' INT TERM HUP
  mon_init
  mon_enter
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
  mon_escalation_stop
  mon_leave
  return 0
}

# -----------------------------------------------------------------------------
# Menu principal
# -----------------------------------------------------------------------------
main_menu() {
  ui_menu "$(t menu_title "$VERSION")" "$(t menu_text "$ADMIN_USER" "$DROPIN")"$'\n\n'"$(t menu_monitor)" \
    "status|$(t m_status)|$(t m_status_d)" \
    "vectors|$(t m_vectors)|$(t m_vectors_d)" \
    "all|$(t m_all)|$(t m_all_d)" \
    "backup|$(t m_backup)|$(t m_backup_d)" \
    "port|$(t m_port)|$(t m_port_d)" \
    "root|$(t m_root)|$(t m_root_d)" \
    "keys|$(t m_keys)|$(t m_keys_d)" \
    "validate|$(t m_validate)|$(t m_validate_d)" \
    "verify|$(t m_verify)|$(t m_verify_d)" \
    "close22|$(t m_close22)|$(t m_close22_d)" \
    "upd|$(t m_upd)|$(t m_upd_d)" \
    "extras|$(t m_extras)|$(t m_extras_d)" \
    "undo|$(t m_undo)|$(t m_undo_d)" \
    "lang|$(t m_lang)|$(t m_lang_d)" \
    "exit|$(t m_exit)|$(t m_exit_d)"
}

main_loop() {
  local c
  while true; do
    c="$(main_menu)" || { printf '\n'; return 0; }
    case "$c" in
      status) status_mode || true;;
      vectors) esc_recap || true;;
      all) apply_all || true;;
      backup) step_backup || true;;
      port) step_port || true;;
      root) step_root || true;;
      keys) step_keys || true;;
      validate) step_validate || true;;
      verify) step_verify || true;;
      close22) step_close22 || true;;
      upd) updates_menu;;
      extras) extras_menu;;
      undo) undo_all || true;;
      lang) case "$UI_LANG" in en) UI_LANG="pt";; pt) UI_LANG="fr";; fr) UI_LANG="es";; *) UI_LANG="en";; esac;;
      "" ) ;;
      *) return 0;;
    esac
  done
}

# -----------------------------------------------------------------------------
# Argumentos, preparação
# -----------------------------------------------------------------------------
usage() {
  local ttl="$PROG $VERSION — $AUTHOR"
  case "$UI_LANG" in
    pt)
      cat <<EOF
$ttl

  sudo $SELF_CMD                    Menu interativo (--lang pt|fr|es)
  sudo $SELF_CMD --status           Relatório de estado, só de leitura (cron/CI)
  $SELF_CMD --vectors               Resumo dos vectores de escalada
  $SELF_CMD --cancel-guard          Cancela a guarda anti-lockout pendente
  $SELF_CMD --restore-guard <dir>   Repõe esse snapshot e reabre a 22 (corrido pela guarda)
  $SELF_CMD --monitor               Painel ao vivo (CPU, memória, disco, rede)
  $SELF_CMD --monitor --interval 1
  $SELF_CMD --dry-run               Simulação: não altera nada
  $SELF_CMD --dry-run --sim-distro almalinux
                                    Fingir outra distribuição (ubuntu, debian,
                                    rhel, centos, almalinux, rocky, fedora...)
  $SELF_CMD --lang en|pt|fr|es      Arrancar nesse idioma
  $SELF_CMD --version               Versão
  $SELF_CMD --help                  Esta ajuda
EOF
      ;;
    fr)
      cat <<EOF
$ttl

  sudo $SELF_CMD                    Menu interactif (--lang pt|fr|es)
  sudo $SELF_CMD --status           Rapport d'état, en lecture seule (cron/CI)
  $SELF_CMD --vectors               Résumé des vecteurs d'escalade
  $SELF_CMD --cancel-guard          Annule la garde anti-verrouillage en attente
  $SELF_CMD --restore-guard <dir>   Restaure ce snapshot et rouvre le 22 (lancé par la garde)
  $SELF_CMD --monitor               Tableau de bord en direct (CPU, mémoire, disque, réseau)
  $SELF_CMD --monitor --interval 1
  $SELF_CMD --dry-run               Simulation : ne modifie rien
  $SELF_CMD --dry-run --sim-distro almalinux
                                    Se faire passer pour une autre distribution
                                    (ubuntu, debian, rhel, centos, almalinux,
                                    rocky, fedora...)
  $SELF_CMD --lang en|pt|fr|es      Démarrer dans cette langue
  $SELF_CMD --version               Version
  $SELF_CMD --help                  Cette aide
EOF
      ;;
    es)
      cat <<EOF
$ttl

  sudo $SELF_CMD                    Menú interactivo (--lang pt|fr|es)
  sudo $SELF_CMD --status           Informe de estado, solo lectura (cron/CI)
  $SELF_CMD --vectors               Resumen de los vectores de escalada
  $SELF_CMD --cancel-guard          Cancela la guarda anti-bloqueo pendiente
  $SELF_CMD --restore-guard <dir>   Restaura ese snapshot y reabre el 22 (lo ejecuta la guarda)
  $SELF_CMD --monitor               Panel en vivo (CPU, memoria, disco, red)
  $SELF_CMD --monitor --interval 1
  $SELF_CMD --dry-run               Simulación: no cambia nada
  $SELF_CMD --dry-run --sim-distro almalinux
                                    Fingir otra distribución (ubuntu, debian,
                                    rhel, centos, almalinux, rocky, fedora...)
  $SELF_CMD --lang en|pt|fr|es      Arrancar en ese idioma
  $SELF_CMD --version               Versión
  $SELF_CMD --help                  Esta ayuda
EOF
      ;;
    *)
      cat <<EOF
$ttl

  sudo $SELF_CMD                    Interactive menu (--lang pt|fr|es)
  sudo $SELF_CMD --status           Read-only status report (cron/CI)
  $SELF_CMD --vectors               Escalation vectors recap
  $SELF_CMD --cancel-guard          Cancel the pending anti-lockout guard
  $SELF_CMD --restore-guard <dir>   Restore that snapshot and reopen 22 (run by the guard)
  $SELF_CMD --monitor               Live dashboard (CPU, memory, disk, network)
  $SELF_CMD --monitor --interval 1
  $SELF_CMD --dry-run               Simulation: changes nothing
  $SELF_CMD --dry-run --sim-distro almalinux
                                    Pretend to be another distro (ubuntu, debian,
                                    rhel, centos, almalinux, rocky, fedora...)
  $SELF_CMD --lang en|pt|fr|es      Start in that language
  $SELF_CMD --version               Version
  $SELF_CMD --help                  This help
EOF
      ;;
  esac
}

setup_simulation() {
  SIM_ROOT="$(mktemp -d 2>/dev/null || echo "/tmp/sshield-sim-$$")"
  mkdir -p "$SIM_ROOT/etc/ssh/sshd_config.d" "$SIM_ROOT/var/backups/sshield" \
           "$SIM_ROOT/var/log" "$SIM_ROOT/home/ubuntu/.ssh" "$SIM_ROOT/etc/systemd/system" \
           "$SIM_ROOT/var/lib/sshield"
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
  STATE_DIR="$SIM_ROOT/var/lib/sshield"
  GUARD_FILE="$STATE_DIR/guard"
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
  VECTORS_ONLY="${VECTORS_ONLY:-false}"
  # Lê o --lang antes de tudo: o --help e os erros de opção também saem no
  # idioma pedido, mesmo quando --lang aparece depois de --help.
  local a prev="" iv
  for a in "$@"; do
    [ "$prev" = "--lang" ] && case "$a" in en|pt|fr|es) UI_LANG="$a";; esac
    case "$a" in
      --lang=*) case "${a#*=}" in en|pt|fr|es) UI_LANG="${a#*=}";; esac;;
      --pt|--portugues) UI_LANG="pt";;
      --fr|--francais|--français) UI_LANG="fr";;
      --es|--espanol|--espanhol|--español) UI_LANG="es";;
      --en|--english) UI_LANG="en";;
    esac
    prev="$a"
  done
  while [ "$#" -gt 0 ]; do
    case "$1" in
      --dry-run) DRY_RUN=true;;
      --status) STATUS_ONLY=true;;
      --monitor) MONITOR_ONLY=true;;
      --interval)
        shift
        iv="${1:-}"
        # só dígitos; depois tira zeros à esquerda, para o teste numérico não
        # depender do tamanho do número
        case "$iv" in
          ''|*[!0-9]*) iv="" ;;
          *) iv="${iv#"${iv%%[!0]*}"}" ;;
        esac
        if [ -z "$iv" ] || [ "${#iv}" -gt 2 ] \
           || [ "$iv" -lt "$MON_INTERVAL_MIN" ] || [ "$iv" -gt "$MON_INTERVAL_MAX" ]; then
          printf '%s\n' "$(t err_interval "$MON_INTERVAL_MIN" "$MON_INTERVAL_MAX" "${1:-}")" >&2
          exit 2
        fi
        MON_INTERVAL="$iv";;
      --sim-distro|--sim) shift; SIM_DISTRO="$(printf '%s' "${1:-}" | tr 'A-Z' 'a-z')";;
      --sim-distro=*|--sim=*) SIM_DISTRO="$(printf '%s' "${1#*=}" | tr 'A-Z' 'a-z')";;
      --vectors) VECTORS_ONLY=true;;
      --cancel-guard) GUARD_CANCEL=true;;
      --restore-guard)
        shift
        # aqui só se confirma que veio um valor (e não outra opção); o caminho
        # em si é validado em restore_guard, já depois do log
        if [ -z "${1:-}" ] || [ "${1#-}" != "$1" ]; then
          printf '%s\n' "$(t err_guard_dir)" >&2
          exit 2
        fi
        GUARD_RESTORE="$1";;
      --lang) shift; UI_LANG="${1:-en}";;
      --lang=*) UI_LANG="${1#*=}";;
      --pt|--portugues) UI_LANG="pt";;
      --fr|--francais|--français) UI_LANG="fr";;
      --es|--espanol|--espanhol|--español) UI_LANG="es";;
      --en|--english) UI_LANG="en";;
      -v|--verbose) VERBOSE=1;;
      --version) printf '%s %s\n' "$PROG" "$VERSION"; exit 0;;
      -h|--help) usage; exit 0;;
      *) printf '%s\n' "$(t err_opt "$1")" >&2; usage >&2; exit 2;;
    esac
    shift
  done
  case "$UI_LANG" in en|pt|fr|es) ;; *) UI_LANG="en";; esac
  if [ -n "$SIM_DISTRO" ] && ! $DRY_RUN; then
    printf '%s\n' "$(t err_sim)" >&2
    exit 2
  fi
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
  detect_tools
  if [ -n "${GUARD_RESTORE:-}" ]; then
    restore_guard "$GUARD_RESTORE"
    exit $?
  fi
  if ${GUARD_CANCEL:-false}; then
    guard_cancel
    printf '%s\n' "$(t s_guard_cancelled)"
    exit 0
  fi
  ADMIN_USER="$(detect_admin_user)"
  log "início: $PROG $VERSION (lang=$UI_LANG dry=$DRY_RUN user=$ADMIN_USER)"

  if $VECTORS_ONLY; then
    UI="text"
    esc_recap
    exit 0
  fi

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
