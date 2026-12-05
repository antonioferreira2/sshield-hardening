# SSHield

**Endurece o SSH de um servidor Ubuntu/Debian em minutos — sem te trancares fora.**
*Harden SSH on an Ubuntu/Debian server in minutes — without locking yourself out.*

Autor / Author: **António Lourenço Ferreira** · Licença / License: MIT · Versão / Version: 1.1.0

---

## Português

### O que é

O SSHield é um único script Bash que aplica, passo a passo e com confirmação em cada alteração, o endurecimento básico do OpenSSH:

| # | Passo | O que faz |
|---|-------|-----------|
| 1 | Backup + `99-hardening.conf` | Guarda `sshd_config` e `sshd_config.d/`, cria o drop-in que o script controla |
| 2 | Porta 2222 | Muda a porta e trata do `ssh.socket` do Ubuntu 22.10+ |
| 3 | Sem root | `PermitRootLogin no` |
| 4 | Só chave | `PasswordAuthentication no` e `KbdInteractiveAuthentication no` |
| 5 | Validar + firewall | `sshd -t` e `ufw limit 2222/tcp` antes de reiniciar |
| 6 | Verificar | `sshd -T` e `ss -tulnp` para confirmar a porta e as opções ativas |
| 7 | Fechar a 22 | Só depois de confirmares que entras pela 2222 numa segunda sessão |

Extras opcionais: UFW com política `deny incoming`, fail2ban (jail `sshd`), atualizações automáticas de segurança, `MaxAuthTries 3`, `LoginGraceTime 30`, `X11Forwarding no`, `ClientAliveInterval`, `AllowUsers`, e **Desfazer** (repõe o último backup).

Também tem um modo **verificar estado** (só leitura, ✅/❌/⚠️) que podes correr por cron ou CI com `--status` — sai com código 1 se algum controlo estiver em falta.

### Instalação

```bash
git clone https://github.com/antonioferreira2/sshield-hardening.git
cd sshield-hardening
sudo ./sshield.sh
```

Não há dependências a instalar: usa `whiptail` (ou `dialog`) se existirem e, caso contrário, um menu de texto simples.

### Uso

```bash
sudo ./sshield.sh              # menu interativo (português; opção 12 muda para inglês)
sudo ./sshield.sh --dry-run    # simulação: mostra tudo, não altera nada
sudo ./sshield.sh --status     # relatório de estado, sem alterações (pode correr sem root)
sudo ./sshield.sh --lang en    # arrancar em inglês
sudo ./sshield.sh --version
sudo ./sshield.sh --help
```

### Monitor ao vivo

Um dashboard estilo `htop`, dentro do mesmo ficheiro, que **só lê** — não altera nada e não precisa de root nem de dependências:

```bash
./sshield.sh --monitor              # atualiza a cada 2 segundos
./sshield.sh --monitor --interval 1 # a cada segundo
```

Mostra CPU total (com histórico em sparkline e por núcleo), memória e swap, disco (`/`) com leitura/escrita por segundo, rede por interface com taxas, os processos que mais consomem CPU (USER, CPU%, MEM%, comando) e a linha **ATIVO**, que segue a árvore de processos do `sshield.sh` (inclui o comando filho que está a correr, ex.: `apt-get`/`dnf`).

Teclas: `q` sair, `+`/`-` aumentar/diminuir o intervalo, `r` limpar o histórico. Num servidor, sugere-se abri-lo noutro terminal ou num split do `tmux` (`Ctrl-b %` ou `Ctrl-b "`), mas o script não cria sessões `tmux` — se não houver terminal interativo imprime **um** frame e sai. O `--dry-run` não o afeta: o monitor já é só de leitura.

### Antes de começares (importante)

1. **Garante que tens uma chave SSH** registada em `~/.ssh/authorized_keys` do utilizador que usas para administrar. O SSHield bloqueia os passos 3 e 4 se não encontrar nenhuma chave — mas confirma tu também.
2. **Abre uma segunda sessão de teste** para a porta 2222 antes de fechar a 22. O passo 7 só corre depois de escreveres a porta nova, e as sessões já abertas não caem.
3. **Tens acesso à consola do servidor** (painel do fornecedor, IPMI, recovery)? É a rede de segurança se algo correr mal.
4. O script só altera `99-hardening.conf` e, quando necessário, comenta linhas conflituosas em ficheiros anteriores de `sshd_config.d/`. Antes de tocar em qualquer coisa guarda um snapshot do estado atual em `/var/backups/sshield/` (`cp -a` de `sshd_config` e de `sshd_config.d/`; não precisa de `rsync`).

### Segurança do próprio script

- Recusa alterações sem root.
- Valida sempre com `sshd -t` antes de reiniciar; se falhar, repõe o snapshot e reinicia com a configuração anterior. Se a reposição também falhar, di-lo e indica o caminho do backup em vez de deixar o sistema a meio.
- Abre a porta nova no UFW antes de mexer na firewall.
- Deteta `ssh.socket` e cria o override `ListenStream=2222` em vez de falhar em silêncio.
- Verifica a precedência de `sshd_config.d/*.conf` (o primeiro valor ganha) e avisa/corrige conflitos como o `50-cloud-init.conf`; se recusares, o passo para em vez de fingir que a opção ficou ativa.
- Regista tudo em `/var/log/sshield.log`.

### Compatibilidade

Pensado e verificado para **Ubuntu 22.04, 24.04 e Debian 12**. Noutras distribuições (Fedora, Arch, …) avisa e não altera nada.

> **Nota honesta:** o script foi validado com `bash -n`, `shellcheck` e em modo `--dry-run` com uma raiz simulada (sshd_config ao estilo Debian, `50-cloud-init.conf`, `ssh.socket`). Não foi testado num servidor Linux real durante o desenvolvimento — testa primeiro numa VM ou contentor.

### Desfazer

Menu → **Desfazer (repor backup)**. Guarda primeiro o estado atual em `pre-undo-<data>`, repõe o `sshd_config` e os ficheiros de `sshd_config.d/` do último backup, remove o drop-in e o override do `ssh.socket`, valida e reinicia (se a validação falhar, volta ao estado `pre-undo`). O UFW e o fail2ban não são desinstalados.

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

SSHield is a single Bash script that applies basic OpenSSH hardening step by step, asking for confirmation at every change: backup + a `99-hardening.conf` drop-in, SSH port 2222, no root login, key-only authentication, `sshd -t` validation plus a UFW rate-limit before restarting, a check of the active config, and closing port 22 only after you confirm a second session on 2222.

Optional extras: UFW with a `deny incoming` policy, fail2ban (`sshd` jail), automatic security updates, `MaxAuthTries 3`, `LoginGraceTime 30`, `X11Forwarding no`, `ClientAliveInterval`, `AllowUsers`, and an **Undo** option that restores the last backup.

A read-only **status** mode (✅/❌/⚠️) can be run from cron or CI with `--status` — it exits with code 1 when any check fails.

### Install

```bash
git clone https://github.com/antonioferreira2/sshield-hardening.git
cd sshield-hardening
sudo ./sshield.sh
```

No dependencies to install: it uses `whiptail` (or `dialog`) when available and falls back to a plain text menu.

### Usage

```bash
sudo ./sshield.sh              # interactive menu (Portuguese; option 12 switches to English)
sudo ./sshield.sh --dry-run    # simulation: shows everything, changes nothing
sudo ./sshield.sh --status     # status report only (works without root)
sudo ./sshield.sh --lang en    # start in English
sudo ./sshield.sh --version
sudo ./sshield.sh --help
```

### Live monitor

An `htop`-style dashboard built into the same file that is **read-only** — it changes nothing and needs neither root nor extra dependencies:

```bash
./sshield.sh --monitor              # refresh every 2 seconds
./sshield.sh --monitor --interval 1 # every second
```

It shows total CPU (sparkline history and per core), memory and swap, disk (`/`) with read/write per second, per-interface network rates, the top CPU processes (USER, CPU%, MEM%, command) and an **ACTIVE** line that follows the `sshield.sh` process tree (including the child command currently running, e.g. `apt-get`/`dnf`).

Keys: `q` quit, `+`/`-` change the interval, `r` clear the history. On a server, run it in another terminal or a `tmux` split (`Ctrl-b %` or `Ctrl-b "`), but the script never creates a `tmux` session — without an interactive terminal it prints **one** frame and exits. `--dry-run` does not affect it: the monitor is read-only anyway.

### Before you start

1. **Make sure you have an SSH key** in `~/.ssh/authorized_keys` for the user you administer with. SSHield blocks steps 3 and 4 if it finds none — check it yourself too.
2. **Open a second test session** on port 2222 before closing port 22. Step 7 only runs after you type the new port, and existing sessions stay up.
3. **Have console access** to the server (provider panel, IPMI, recovery) as a safety net.
4. The script only writes `99-hardening.conf` and, when needed, comments conflicting lines in earlier `sshd_config.d/` files. Before touching anything it snapshots the current state under `/var/backups/sshield/` (`cp -a` of `sshd_config` and `sshd_config.d/`; no `rsync` required).

### Safety

- Refuses to change anything without root.
- Always validates with `sshd -t` before restarting; on failure it restores the snapshot and restarts with the previous configuration. If the restore itself fails, it says so and prints the backup path instead of leaving the system half-applied.
- Opens the new port in UFW before touching the firewall.
- Detects socket-activated SSH and creates the `ListenStream=2222` override instead of silently failing.
- Checks `sshd_config.d/*.conf` precedence (first value wins) and fixes conflicts such as `50-cloud-init.conf`; if you decline, the step stops instead of pretending the option took effect.
- Logs everything to `/var/log/sshield.log`.

### Compatibility and testing

Targets **Ubuntu 22.04, 24.04 and Debian 12**. On other distributions it warns and changes nothing.

> **Honest note:** validated with `bash -n`, `shellcheck` and `--dry-run` against a simulated root (Debian-like sshd_config, `50-cloud-init.conf`, `ssh.socket`). It has not been run on a real Linux server during development — try it on a VM or container first.

### Videos

Two-minute walkthrough with narration and subtitles burned into the picture (no sidecar file needed to read them):

- `sshield_video_pt.mp4` — Portuguese (1:51), subtitles burned in
- `sshield_video_en.mp4` — English (1:59), subtitles burned in
- `sshield_video_pt.srt` / `sshield_video_en.srt` — subtitle files, kept for reuse, edits or translation

### License

MIT. No warranty: test before using it in production.
