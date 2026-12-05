# SSHield

**Endurece o SSH de um servidor Ubuntu/Debian em minutos — sem te trancares fora.**
*Harden SSH on an Ubuntu/Debian server in minutes — without locking yourself out.*

Autor / Author: **António Lourenço Ferreira** · Licença / License: MIT · Versão / Version: 1.2.0

---

## Português

### O que é

O SSHield é um único script Bash que aplica, passo a passo e com confirmação em cada alteração, o endurecimento básico do OpenSSH:

| # | Passo | O que faz |
|---|-------|-----------|
| 1 | Backup + `99-hardening.conf` | Guarda `sshd_config` e `sshd_config.d/`, cria o drop-in que o script controla |
| 2 | Porta 2222 | Muda a porta e trata do `ssh.socket` do Ubuntu 22.10+ e da etiqueta `ssh_port_t` no SELinux |
| 3 | Sem root | `PermitRootLogin no` |
| 4 | Só chave | `PasswordAuthentication no` e `KbdInteractiveAuthentication no` |
| 5 | Validar + firewall | `sshd -t` e `ufw limit` ou `firewall-cmd` (rich rule com limite) antes de reiniciar |
| 6 | Verificar | `sshd -T` e `ss -tulnp` para confirmar a porta e as opções ativas |
| 7 | Fechar a 22 | Só depois de confirmares que entras pela 2222 numa segunda sessão |

Extras opcionais: UFW ou firewalld com política `deny incoming`, SELinux (etiquetar a porta SSH), fail2ban (jail `sshd`), atualizações automáticas de segurança (`unattended-upgrades` ou `dnf-automatic`/`yum-cron`), `MaxAuthTries 3`, `LoginGraceTime 30`, `X11Forwarding no`, `ClientAliveInterval`, `AllowUsers`, e **Desfazer** (repõe o último backup).

O menu **Atualizações** tem três escolhas — `update` (só o índice), `upgrade` (instala) e **ambas** — e regista cada operação para poder ser revertida individualmente.

Também tem um modo **verificar estado** (só leitura, ✅/❌/⚠️) que podes correr por cron ou CI com `--status` — sai com 1 se algum controlo estiver em falta e com 3 quando o relatório fica por concluir (sem root só parte da configuração é legível). Códigos de saída: `0` tudo verificado e sem falhas, `1` controlos em falta, `3` por concluir (tipicamente sem root), `2` erro de utilização ou sem sshd. Inclui uma auditoria de escalada de privilégios, também só de leitura: sudo com `NOPASSWD`/comandos de risco, binários SUID/SGID, cron/timers graváveis por outros, capabilities perigosas, parâmetros de kernel em `/proc/sys` (`kptr_restrict`, `dmesg_restrict`, `perf_event_paranoid`, `ptrace_scope`, `protected_symlinks`), processos root a correr de caminhos graváveis e credenciais/chaves legíveis por outros.

### Instalação

Uma linha, a partir do GitHub — fica em `/usr/local/bin/sshield` e passa a estar disponível para todos os utilizadores, em qualquer diretório:

```bash
curl -fsSL https://raw.githubusercontent.com/antonioferreira2/sshield-hardening/main/install.sh | sudo bash
sshield --help
```

Ou a partir do repositório clonado:

```bash
git clone https://github.com/antonioferreira2/sshield-hardening.git
cd sshield-hardening
sudo bash install.sh
```

Sem root, só para a tua conta (fica em `~/.local/bin/sshield`, que o `~/.profile` já põe no PATH):

```bash
bash install.sh --user
```

Para desinstalar: `sudo rm -f /usr/local/bin/sshield` (ou `rm -f ~/.local/bin/sshield` numa instalação `--user`). Não há dependências a instalar: usa `whiptail` (ou `dialog`) se existirem e, caso contrário, um menu de texto simples.

### Uso

```bash
sudo ./sshield.sh              # menu interativo (inglês por omissão; opção 14 muda de idioma)
sudo ./sshield.sh --dry-run    # simulação: mostra tudo, não altera nada
./sshield.sh --dry-run --sim-distro almalinux  # simula a família RHEL (dnf/firewalld/SELinux) em qualquer máquina
sudo ./sshield.sh --status     # relatório de estado, sem alterações (sem root corre, mas sai com 3: não verifica tudo)
sudo ./sshield.sh --vectors    # resumo dos seis vectores de escalada, com o estado de cada um
sudo ./sshield.sh --lang pt    # arrancar em português (en|pt|fr|es; inglês por omissão)
sudo ./sshield.sh --version
sudo ./sshield.sh --help
```

A interface é em **inglês por omissão**, com `pt`, `fr` e `es` selecionáveis (`--lang` ou a opção 14 do menu, que roda en → pt → fr → es). O resumo de vectores está traduzido nas quatro línguas e o resto do programa em inglês e português; em `fr` e `es`, o que ainda não tem tradução aparece em inglês.

### Monitor ao vivo

Um dashboard estilo `htop`, dentro do mesmo ficheiro, que **só lê** — não altera nada e não precisa de root nem de dependências:

```bash
./sshield.sh --monitor              # atualiza a cada 2 segundos
./sshield.sh --monitor --interval 1 # a cada segundo
```

Mostra CPU total (com histórico em sparkline e por núcleo), memória e swap, disco (`/`) com leitura/escrita por segundo, rede por interface com taxas, os processos que mais consomem CPU (USER, CPU%, MEM%, comando) e a linha **ATIVO**, que segue a árvore de processos do `sshield.sh` (inclui o comando filho que está a correr, ex.: `apt-get`/`dnf`) e a linha **ESCALADA**, com o resumo dos vetores de escalada encontrados. A auditoria de escalada demora alguns segundos (medido: ~3,7 s num servidor com ~2 mil processos), por isso corre em segundo plano a cada ~60 s: o dashboard nunca espera por ela — mostra `auditoria em curso…` enquanto a primeira corre e passa a mostrar o resultado assim que fica pronto.

Teclas: `q` sair, `+`/`-` aumentar/diminuir o intervalo, `r` limpar o histórico. Num servidor, sugere-se abri-lo noutro terminal ou num split do `tmux` (`Ctrl-b %` ou `Ctrl-b "`), mas o script não cria sessões `tmux` — se não houver terminal interativo imprime **um** frame e sai. O `--dry-run` não o afeta: o monitor já é só de leitura.

### Antes de começares (importante)

1. **Garante que tens uma chave SSH** registada em `~/.ssh/authorized_keys` do utilizador que usas para administrar. O SSHield bloqueia os passos 3 e 4 se não encontrar nenhuma chave — mas confirma tu também.
2. **Abre uma segunda sessão de teste** para a porta 2222 antes de fechar a 22. O passo 7 só corre depois de escreveres a porta nova, e as sessões já abertas não caem.
3. **Tens acesso à consola do servidor** (painel do fornecedor, IPMI, recovery)? É a rede de segurança se algo correr mal.
4. O script só altera `99-hardening.conf` e, quando necessário, comenta linhas conflituosas em ficheiros anteriores de `sshd_config.d/`. Antes de tocar em qualquer coisa guarda um snapshot do estado atual em `/var/backups/sshield/` (`cp -a` de `sshd_config` e de `sshd_config.d/`; não precisa de `rsync`).

### Segurança do próprio script

- Recusa alterações sem root.
- Valida sempre com `sshd -t` antes de reiniciar; se falhar, repõe o snapshot e reinicia com a configuração anterior. Se a reposição também falhar, di-lo e indica o caminho do backup em vez de deixar o sistema a meio.
- Abre a porta nova no UFW/firewalld **antes** de mexer na firewall e etiqueta-a no SELinux.
- Deteta `ssh.socket` e cria o override `ListenStream=2222` em vez de falhar em silêncio.
- Verifica a precedência de `sshd_config.d/*.conf` (o primeiro valor ganha) e avisa/corrige conflitos como o `50-cloud-init.conf`; se recusares, o passo para em vez de fingir que a opção ficou ativa.
- Regista tudo em `/var/log/sshield.log`.

### Compatibilidade

Ao arrancar, deteta a distribuição em `/etc/os-release` e adapta menus, mensagens e ferramentas:

- **Família Debian** (Ubuntu, Debian, Linux Mint, Pop!_OS, …): `apt`, `ufw`, `unattended-upgrades`.
- **Família RHEL** (RHEL, CentOS Stream, AlmaLinux, Rocky, Fedora, Oracle Linux): `dnf` (ou `yum`), `firewalld`, SELinux (`semanage port -a -t ssh_port_t`), `dnf-automatic`/`yum-cron`.
- Só aparecem no menu os extras que fazem sentido: firewall apenas se existir (ou para instalar), SELinux apenas quando está ativo.

Validado em **Ubuntu 22.04** e em modo `--dry-run` com `--sim-distro` para AlmaLinux/Rocky e Debian. Noutras distribuições avisa e não altera nada.

> **Nota honesta:** o script foi validado com `bash -n`, `shellcheck` e em modo `--dry-run` com uma raiz simulada (sshd_config ao estilo Debian, `50-cloud-init.conf`, `ssh.socket`). Não foi testado num servidor Linux real durante o desenvolvimento — testa primeiro numa VM ou contentor.

### Atualizações do sistema

Menu → **Atualizações** (ou `Extras → Atualizações do sistema`):

| Escolha | O que faz | Reversão |
|---------|-----------|----------|
| `update` | Atualiza só o índice (`apt-get update` / `dnf makecache`) | Nada a reverter — não instala pacotes |
| `upgrade` | Instala as atualizações (`apt-get upgrade` / `dnf upgrade`) | Guarda as versões antes e instala-as de novo |
| **ambas** | `update` seguido de `upgrade` | Reverte como o `upgrade` |

Antes de cada operação o script grava `pkgs.before` (versões de todos os pacotes) em `/var/backups/sshield/pkg/<data>-<ação>/`, com `meta` (`action`, `date`, `record`). A reversão (`Reverter uma operação`) usa `dnf history undo <id>` na família RHEL e `apt-get install --allow-downgrades pkg=versão` na Debian. Em modo `--dry-run` tudo é registado no log sem alterar o sistema.

### Desfazer

Menu → **Desfazer (repor backup)**. Guarda primeiro o estado atual em `pre-undo-<data>`, repõe o `sshd_config` e os ficheiros de `sshd_config.d/` do último backup, remove o drop-in e o override do `ssh.socket`, valida e reinicia (se a validação falhar, volta ao estado `pre-undo`). O UFW/firewalld e o fail2ban não são desinstalados, e as atualizações de pacotes revertem-se no menu **Atualizações**.

### Vídeos

Apresentação de 2 minutos, com narração e legendas já gravadas na imagem (não precisas de ficheiro à parte para as ler):

- `sshield_video_pt.mp4` — português (1:51 min), legendas queimadas
- `sshield_video_en.mp4` — inglês (1:59 min), legendas queimadas
- `sshield_video_pt.srt` / `sshield_video_en.srt` — legendas em ficheiro separado, para reutilizar, editar ou traduzir

### Licença

MIT — usa, altera e partilha. Sem garantias: testa antes de aplicar em produção.

---

## English

### What it is

SSHield is a single Bash script that applies basic OpenSSH hardening step by step, asking for confirmation at every change: backup + a `99-hardening.conf` drop-in, SSH port 2222 (plus the SELinux `ssh_port_t` label where it applies), no root login, key-only authentication, `sshd -t` validation plus a UFW or firewalld rate-limit before restarting, a check of the active config, and closing port 22 only after you confirm a second session on 2222.

Optional extras: UFW or firewalld with a `deny incoming` policy, SELinux port labelling, fail2ban (`sshd` jail), automatic security updates (`unattended-upgrades` or `dnf-automatic`/`yum-cron`), `MaxAuthTries 3`, `LoginGraceTime 30`, `X11Forwarding no`, `ClientAliveInterval`, `AllowUsers`, and an **Undo** option that restores the last backup.

The **Updates** menu offers three choices — `update` (index only), `upgrade` (install) and **both** — and records each operation so it can be reverted on its own.

A read-only **status** mode (✅/❌/⚠️) can be run from cron or CI with `--status` — it exits with 1 when any check fails and 3 when the report is inconclusive (without root only part of the configuration is readable). Exit codes: `0` everything checked and passing, `1` failing checks, `3` inconclusive (typically without root), `2` usage error or no sshd. It includes a read-only privilege-escalation audit: sudo with `NOPASSWD`/risky commands, SUID/SGID binaries, cron/timers writable by others, dangerous capabilities, `/proc/sys` kernel settings (`kptr_restrict`, `dmesg_restrict`, `perf_event_paranoid`, `ptrace_scope`, `protected_symlinks`), root processes running from writable paths and credentials/keys readable by others.

### Install

One line from GitHub — it goes to `/usr/local/bin/sshield` and is available to every user, from any directory:

```bash
curl -fsSL https://raw.githubusercontent.com/antonioferreira2/sshield-hardening/main/install.sh | sudo bash
sshield --help
```

Or from a cloned repository:

```bash
git clone https://github.com/antonioferreira2/sshield-hardening.git
cd sshield-hardening
sudo bash install.sh
```

Without root, for your account only (goes to `~/.local/bin/sshield`, which `~/.profile` already puts on PATH):

```bash
bash install.sh --user
```

To uninstall: `sudo rm -f /usr/local/bin/sshield` (or `rm -f ~/.local/bin/sshield` for a `--user` install). No dependencies to install: it uses `whiptail` (or `dialog`) when available and falls back to a plain text menu.

### Usage

```bash
sudo ./sshield.sh              # interactive menu (English by default; option 14 switches language)
sudo ./sshield.sh --dry-run    # simulation: shows everything, changes nothing
./sshield.sh --dry-run --sim-distro almalinux  # simulate the RHEL family (dnf/firewalld/SELinux) anywhere
sudo ./sshield.sh --status     # status report only (works without root, but exits 3: it cannot check everything)
sudo ./sshield.sh --vectors    # recap of the six escalation vectors, with each one's state
sudo ./sshield.sh --lang pt    # start in Portuguese (en|pt|fr|es; English by default)
sudo ./sshield.sh --version
sudo ./sshield.sh --help
```

The interface is **English by default**, with `pt`, `fr` and `es` selectable (`--lang` or option 14 in the menu, which cycles en → pt → fr → es). The vectors recap is translated into all four languages and the rest of the program into English and Portuguese; in `fr` and `es`, anything not yet translated falls back to English.

### Live monitor

An `htop`-style dashboard built into the same file that is **read-only** — it changes nothing and needs neither root nor extra dependencies:

```bash
./sshield.sh --monitor              # refresh every 2 seconds
./sshield.sh --monitor --interval 1 # every second
```

It shows total CPU (sparkline history and per core), memory and swap, disk (`/`) with read/write per second, per-interface network rates, the top CPU processes (USER, CPU%, MEM%, command), an **ACTIVE** line that follows the `sshield.sh` process tree (including the child command currently running, e.g. `apt-get`/`dnf`) and an **ESCALATION** line summarising the privilege-escalation vectors found. The escalation audit takes a few seconds (measured: ~3.7 s on a server with ~2k processes), so it runs in the background about every 60 s: the dashboard never waits for it — it shows `audit in progress…` while the first one runs and switches to the result as soon as it is ready.

Keys: `q` quit, `+`/`-` change the interval, `r` clear the history. On a server, run it in another terminal or a `tmux` split (`Ctrl-b %` or `Ctrl-b "`), but the script never creates a `tmux` session — without an interactive terminal it prints **one** frame and exits. `--dry-run` does not affect it: the monitor is read-only anyway.

### Before you start

1. **Make sure you have an SSH key** in `~/.ssh/authorized_keys` for the user you administer with. SSHield blocks steps 3 and 4 if it finds none — check it yourself too.
2. **Open a second test session** on port 2222 before closing port 22. Step 7 only runs after you type the new port, and existing sessions stay up.
3. **Have console access** to the server (provider panel, IPMI, recovery) as a safety net.
4. The script only writes `99-hardening.conf` and, when needed, comments conflicting lines in earlier `sshd_config.d/` files. Before touching anything it snapshots the current state under `/var/backups/sshield/` (`cp -a` of `sshd_config` and `sshd_config.d/`; no `rsync` required).

### Safety

- Refuses to change anything without root.
- Always validates with `sshd -t` before restarting; on failure it restores the snapshot and restarts with the previous configuration. If the restore itself fails, it says so and prints the backup path instead of leaving the system half-applied.
- Opens the new port in UFW/firewalld **before** touching the firewall and labels it in SELinux.
- Detects socket-activated SSH and creates the `ListenStream=2222` override instead of silently failing.
- Checks `sshd_config.d/*.conf` precedence (first value wins) and fixes conflicts such as `50-cloud-init.conf`; if you decline, the step stops instead of pretending the option took effect.
- Logs everything to `/var/log/sshield.log`.

### Compatibility and testing

On start-up it detects the distribution from `/etc/os-release` and adapts menus, messages and tools:

- **Debian family** (Ubuntu, Debian, Linux Mint, Pop!_OS, …): `apt`, `ufw`, `unattended-upgrades`.
- **RHEL family** (RHEL, CentOS Stream, AlmaLinux, Rocky, Fedora, Oracle Linux): `dnf` (or `yum`), `firewalld`, SELinux (`semanage port -a -t ssh_port_t`), `dnf-automatic`/`yum-cron`.
- Only the extras that make sense are shown: firewall when one exists (or can be installed), SELinux only when it is active.

Validated on **Ubuntu 22.04** and in `--dry-run` with `--sim-distro` for AlmaLinux/Rocky and Debian. On other distributions it warns and changes nothing.

> **Honest note:** validated with `bash -n`, `shellcheck` and `--dry-run` against a simulated root (Debian-like sshd_config, `50-cloud-init.conf`, `ssh.socket`). It has not been run on a real Linux server during development — try it on a VM or container first.

### System updates

Menu → **Updates** (or `Extras → System updates`):

| Choice | What it does | Revert |
|--------|--------------|--------|
| `update` | Refreshes the package index only (`apt-get update` / `dnf makecache`) | Nothing to revert — no packages installed |
| `upgrade` | Installs the updates (`apt-get upgrade` / `dnf upgrade`) | Saves the previous versions and installs them again |
| **both** | `update` followed by `upgrade` | Reverts like `upgrade` |

Before each operation the script writes `pkgs.before` (every installed version) to `/var/backups/sshield/pkg/<date>-<action>/`, with a `meta` file (`action`, `date`, `record`). Reverting (`Revert an operation`) uses `dnf history undo <id>` on the RHEL family and `apt-get install --allow-downgrades pkg=version` on Debian. Under `--dry-run` everything is logged without changing the system.

### Undo

Menu → **Undo (restore backup)**. It first saves the current state as `pre-undo-<date>`, restores `sshd_config` and the `sshd_config.d/` files from the last backup, removes the drop-in and the `ssh.socket` override, validates and restarts (if validation fails it goes back to the `pre-undo` state). UFW/firewalld and fail2ban are not uninstalled, and package updates are reverted from the **Updates** menu instead.

### Videos

Two-minute walkthrough with narration and subtitles burned into the picture (no sidecar file needed to read them):

- `sshield_video_pt.mp4` — Portuguese (1:51), subtitles burned in
- `sshield_video_en.mp4` — English (1:59), subtitles burned in
- `sshield_video_pt.srt` / `sshield_video_en.srt` — subtitle files, kept for reuse, edits or translation

### License

MIT. No warranty: test before using it in production.
