# SSHield

**Endurece o SSH de um servidor Ubuntu/Debian em minutos — sem te trancares fora.**

Autor: **António Lourenço Ferreira** · Licença: MIT · Versão: 1.2.3

*Read this in [English](README.md).*

---

## O que é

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

Cada passo que altera a configuração do sshd confirma o estado efetivo com `sshd -T` (e, quando o serviço é reiniciado, se a porta está mesmo à escuta) e repõe o snapshot do passo se divergir do pretendido; em modo `ssh.socket` a diretiva `Port` é ignorada, por isso a confirmação segue o `ListenStream` e o listener do socket.

Extras opcionais: UFW ou firewalld com política `deny incoming`, SELinux (etiquetar a porta SSH), fail2ban (jail `sshd`), atualizações automáticas de segurança (`unattended-upgrades` ou `dnf-automatic`/`yum-cron`), `MaxAuthTries 3`, `LoginGraceTime 30`, `X11Forwarding no`, `ClientAliveInterval`, `AllowUsers`, e **Desfazer** (repõe o último backup).

O menu **Atualizações** tem três escolhas — `update` (só o índice), `upgrade` (instala) e **ambas** — e regista cada operação para poder ser revertida individualmente.

Também tem um modo **verificar estado** (só leitura, ✅/❌/⚠️) que podes correr por cron ou CI com `--status` — sai com 1 se algum controlo estiver em falta e com 3 quando o relatório fica por concluir (sem root só parte da configuração é legível). Códigos de saída: `0` tudo verificado e sem falhas, `1` controlos em falta, `3` por concluir (tipicamente sem root), `2` erro de utilização ou sem sshd. Inclui uma auditoria de escalada de privilégios, também só de leitura: sudo com `NOPASSWD`/comandos de risco, binários SUID/SGID, cron/timers graváveis por outros, capabilities perigosas, parâmetros de kernel em `/proc/sys` (`kptr_restrict`, `dmesg_restrict`, `perf_event_paranoid`, `ptrace_scope`, `protected_symlinks`), processos root a correr de caminhos graváveis e credenciais/chaves legíveis por outros.

## Instalação

O repositório é **privado**, por isso não há `curl | sudo bash` anónimo: o `raw.githubusercontent.com` devolve 404 sem credenciais. Instala a partir de um clone — o instalador usa o `sshield.sh` ao lado e não precisa de rede:

```bash
git clone git@github.com:antonioferreira2/sshield-hardening.git
cd sshield-hardening
git checkout v1.2.3           # a versão que o instalador fixa
sudo bash install.sh          # /usr/local/bin/sshield, para todos os utilizadores
sshield --help
```

Sem chave SSH nesta máquina? Usa a CLI do GitHub, que também clona por HTTPS:

```bash
gh auth login
gh repo clone antonioferreira2/sshield-hardening
cd sshield-hardening && sudo bash install.sh
```

Sem root, só para a tua conta (fica em `~/.local/bin/sshield`, que o `~/.profile` já põe no PATH):

```bash
bash install.sh --user
```

Para instalar num servidor onde não tens o repositório clonado — copia os dois ficheiros; o instalador usa o `sshield.sh` que estiver ao lado:

```bash
scp install.sh sshield.sh utilizador@servidor:/tmp/
ssh utilizador@servidor 'sudo bash /tmp/install.sh'
```

Se preferires não clonar, o `install.sh` também descarrega o `sshield.sh` sozinho quando `GH_TOKEN` (um token com **Contents: read**) está definido, ou quando o `gh` está autenticado e corres com `--user`; caso contrário explica estes caminhos e termina com um erro claro.

De qualquer forma o instalador instala a tag que fixa (`v1.2.3`), e não o que estiver no `main`: verifica primeiro o SHA-256 do `sshield.sh` e recusa copiar o que não corresponder, por isso um clone noutro commit, um download corrompido ou um ficheiro adulterado são reportados em vez de instalados.

Para desinstalar: `sudo rm -f /usr/local/bin/sshield` (ou `rm -f ~/.local/bin/sshield` numa instalação `--user`). Não há dependências a instalar: usa `whiptail` (ou `dialog`) se existirem e, caso contrário, um menu de texto simples.

## Uso

```bash
sudo ./sshield.sh              # menu interativo (inglês por omissão; opção 14 muda de idioma)
sudo ./sshield.sh --dry-run    # simulação: mostra tudo, não altera nada
./sshield.sh --dry-run --sim-distro almalinux  # simula a família RHEL (dnf/firewalld/SELinux) em qualquer máquina
sudo ./sshield.sh --status     # relatório de estado, sem alterações (sem root corre, mas sai com 3: não verifica tudo)
sudo ./sshield.sh --vectors    # resumo dos seis vectores de escalada, com o estado de cada um
sudo ./sshield.sh --cancel-guard  # cancela a guarda anti-lockout pendente depois de confirmares o acesso
sudo ./sshield.sh --restore-guard /var/backups/sshield/<snapshot>
                               # o que o timer da guarda corre: repõe esse snapshot e reabre a 22
sudo ./sshield.sh --lang pt    # arrancar em português (en|pt|fr|es; inglês por omissão)
sudo ./sshield.sh --version
sudo ./sshield.sh --help
```

A interface é em **inglês por omissão**, com `pt`, `fr` e `es` selecionáveis (`--lang` ou a opção 14 do menu, que roda en → pt → fr → es). O menu, os diálogos, o relatório de estado, a auditoria de escalada e o monitor estão traduzidos nas quatro línguas, incluindo os botões do whiptail; o que não tiver tradução cai para inglês.

Antes de cada passo que escreve alguma coisa, o menu mostra um **diff unificado** (`diff -u`) do que vai mudar — o drop-in `99-hardening.conf`, o `sshd_config` quando é preciso acrescentar o `Include` e o override do `ssh.socket` — e só escreve depois de confirmares; quando nada muda, di-lo, e o `--dry-run` imprime o mesmo diff sem escrever.

A **guarda anti-lockout** opcional é um timer `systemd-run` (600 s, `SSHIELD_GUARD_SECONDS` para mudar) agendado antes de um passo que te possa cortar o acesso. Quando dispara, corre `--restore-guard <snapshot>`, que repõe esse snapshot, reabre a porta 22 na firewall e recarrega o sshd; o `--cancel-guard` cancela o timer depois de confirmares uma sessão na porta nova.

## Monitor ao vivo

Um dashboard estilo `htop`, dentro do mesmo ficheiro, que **só lê** — não altera nada e não precisa de root nem de dependências:

```bash
./sshield.sh --monitor              # atualiza a cada 2 segundos
./sshield.sh --monitor --interval 1 # a cada segundo
```

Mostra CPU total (com histórico em sparkline e por núcleo), memória e swap, disco (`/`) com leitura/escrita por segundo, rede por interface com taxas, os processos que mais consomem CPU (USER, CPU%, MEM%, comando) e a linha **ATIVO**, que segue a árvore de processos do `sshield.sh` (inclui o comando filho que está a correr, ex.: `apt-get`/`dnf`) e a linha **ESCALADA**, com o resumo dos vetores de escalada encontrados. A auditoria de escalada demora alguns segundos (medido: ~3,7 s num servidor com ~2 mil processos), por isso corre em segundo plano a cada ~60 s: o dashboard nunca espera por ela — mostra `auditoria em curso…` enquanto a primeira corre e passa a mostrar o resultado assim que fica pronto.

Teclas: `q` sair, `+`/`-` aumentar/diminuir o intervalo, `r` limpar o histórico. Num servidor, sugere-se abri-lo noutro terminal ou num split do `tmux` (`Ctrl-b %` ou `Ctrl-b "`), mas o script não cria sessões `tmux` — se não houver terminal interativo imprime **um** frame e sai. O `--dry-run` não o afeta: o monitor já é só de leitura.

## Antes de começares (importante)

1. **Garante que tens uma chave SSH** registada em `~/.ssh/authorized_keys` do utilizador que usas para administrar. O SSHield bloqueia os passos 3 e 4 se não encontrar nenhuma chave — mas confirma tu também.
2. **Abre uma segunda sessão de teste** para a porta 2222 antes de fechar a 22. O passo 7 só corre depois de escreveres a porta nova, e as sessões já abertas não caem.
3. **Tens acesso à consola do servidor** (painel do fornecedor, IPMI, recovery)? É a rede de segurança se algo correr mal.
4. O script só altera `99-hardening.conf` e, quando necessário, comenta linhas conflituosas em ficheiros anteriores de `sshd_config.d/`. Antes de tocar em qualquer coisa guarda um snapshot do estado atual em `/var/backups/sshield/` (`cp -a` de `sshd_config` e de `sshd_config.d/`; não precisa de `rsync`).

## Segurança do próprio script

- Recusa alterações sem root.
- Valida sempre com `sshd -t` antes de reiniciar; se falhar, repõe o snapshot e reinicia com a configuração anterior. Se a reposição também falhar, di-lo e indica o caminho do backup em vez de deixar o sistema a meio.
- Confirma o estado efetivo depois de cada passo (`sshd -T` e, após um reinício, a porta à escuta) e repõe o snapshot se divergir; em modo `ssh.socket` confirma o listener do socket em vez da linha `Port`, que essa unidade ignora.
- Abre a porta nova no UFW/firewalld **antes** de mexer na firewall e etiqueta-a no SELinux.
- Deteta `ssh.socket` e cria o override `ListenStream=2222` em vez de falhar em silêncio.
- Verifica a precedência de `sshd_config.d/*.conf` (o primeiro valor ganha) e avisa/corrige conflitos como o `50-cloud-init.conf`; se recusares, o passo para em vez de fingir que a opção ficou ativa.
- Regista tudo em `/var/log/sshield.log`.

## Compatibilidade

Ao arrancar, deteta a distribuição em `/etc/os-release` e adapta menus, mensagens e ferramentas:

- **Família Debian** (Ubuntu, Debian, Linux Mint, Pop!_OS, …): `apt`, `ufw`, `unattended-upgrades`.
- **Família RHEL** (RHEL, CentOS Stream, AlmaLinux, Rocky, Fedora, Oracle Linux): `dnf` (ou `yum`), `firewalld`, SELinux (`semanage port -a -t ssh_port_t`), `dnf-automatic`/`yum-cron`.
- Só aparecem no menu os extras que fazem sentido: firewall apenas se existir (ou para instalar), SELinux apenas quando está ativo.

Validado em **Ubuntu 22.04** e em **Rocky 9**: o self-test corre no CI em contentores descartáveis reais para os dois, com SSH ativado por socket no Ubuntu 24.04 e com `dnf`, `firewalld` e ferramentas SELinux a sério no Rocky 9 (sem `--sim-distro`). O Debian só foi exercitado em `--dry-run` com `--sim-distro`. Noutras distribuições avisa e não altera nada.

> **Nota honesta:** `bash -n` e `shellcheck` limpos, `--dry-run` num servidor Ubuntu 22.04 real e `sshield_selftest.sh` a passar de ponta a ponta em contentores systemd descartáveis (Ubuntu 22.04 com `ssh.service`, 24.04 com `ssh.socket`, Rocky 9 com `dnf` e `firewalld`) e no CI. Nunca foi aplicado a sério num servidor de produção: fechar a porta 22 e o lockdown só correram em contentores descartáveis — testa primeiro numa VM.

## Integração contínua

O `.github/workflows/ci.yml` corre em cada push para `main` e em pull requests:

- `gitleaks` sobre o histórico completo (bloqueante; o que encontrar aparece com o valor censurado).
- `bash -n` e `shellcheck -x --severity=warning` sobre `sshield.sh`, `install.sh` e `sshield_selftest.sh` (ambos bloqueantes).
- `sshield_selftest.sh --with-lockdown` em contentores systemd descartáveis: **Ubuntu 22.04** com `ssh.service` e **Ubuntu 24.04** com `ssh.socket` (socket activation; o job falha se o socket não estiver ativo), mais um job separado de **Rocky 9** que exercita `dnf`, `firewalld` e SELinux a sério em vez de depender de `--sim-distro`.

Nada corre contra um servidor real: o repositório é montado só de leitura no contentor e o transcript sobe como artefacto do build.

Para correr o mesmo self-test localmente com Docker (não toca na tua máquina):

```bash
bash .github/scripts/run-selftest-in-container.sh 22.04
bash .github/scripts/run-selftest-in-container.sh 24.04
bash .github/scripts/run-selftest-in-container.sh rocky9
```

Descarrega o `jrei/systemd-ubuntu:<versão>` para as versões de Ubuntu e o `geerlingguy/docker-rockylinux9-ansible` (com recurso a `rockylinux:9`) para o `rocky9`, precisa de um daemon Docker utilizável, grava os logs em `ci-logs/<versão>/` (ignorado pelo git) e sai com código diferente de zero quando o self-test reporta falhas.

### Hook de pré-commit

O `.githooks/pre-commit` varre as alterações em stage com o `gitleaks`, por isso um segredo é recusado antes de se tornar commit, em vez de só na corrida de CI depois do push. Ativa-o uma vez por clone:

```bash
git config core.hooksPath .githooks
```

Precisa do `gitleaks` no PATH; sem ele o hook avisa e deixa o commit passar, e o CI continua a ser a rede de segurança. `git commit --no-verify` salta o hook num único commit. Os resultados vêm redigidos — regra, ficheiro e linha, nunca o valor — e a varredura é `--staged`, logo só lê o que o commit acrescentaria.

## Atualizações do sistema

Menu → **Atualizações** (ou `Extras → Atualizações do sistema`):

| Escolha | O que faz | Reversão |
|---------|-----------|----------|
| `update` | Atualiza só o índice (`apt-get update` / `dnf makecache`) | Nada a reverter — não instala pacotes |
| `upgrade` | Instala as atualizações (`apt-get upgrade` / `dnf upgrade`) | Guarda as versões antes e instala-as de novo |
| **ambas** | `update` seguido de `upgrade` | Reverte como o `upgrade` |

Antes de cada operação o script grava `pkgs.before` (versões de todos os pacotes) em `/var/backups/sshield/pkg/<data>-<ação>/`, com `meta` (`action`, `date`, `record`). A reversão (`Reverter uma operação`) usa `dnf history undo <id>` na família RHEL e `apt-get install --allow-downgrades pkg=versão` na Debian. Em modo `--dry-run` tudo é registado no log sem alterar o sistema.

## Desfazer

Menu → **Desfazer (repor backup)**. Guarda primeiro o estado atual em `pre-undo-<data>`, repõe o `sshd_config` e os ficheiros de `sshd_config.d/` do último backup, remove o drop-in e o override do `ssh.socket`, valida e reinicia (se a validação falhar, volta ao estado `pre-undo`). O UFW/firewalld e o fail2ban não são desinstalados, e as atualizações de pacotes revertem-se no menu **Atualizações**.

## Capturas de ecrã

A consola, como aparece num contentor Ubuntu 24.04 descartável (execuções só de leitura; nada foi aplicado):

![Menu principal](screenshots/01-menu.png)

![Relatório de estado](screenshots/02-status.png)

![Vectores de escalada](screenshots/03-vectors.png)

Resumo do self-test — `sshield_selftest.sh --with-lockdown` no mesmo contentor. O número de verificações depende da distribuição (a família RHEL corre mais algumas de firewall), por isso o critério é o resultado, não o total: todas têm de passar e nenhuma pode falhar.

![Resumo do self-test](screenshots/04-selftest.png)

## Licença

MIT — usa, altera e partilha. Sem garantias: testa antes de aplicar em produção.
