# SSHield

**Harden SSH on an Ubuntu/Debian server in minutes — without locking yourself out.**

*Leia isto em [português](README.pt.md).*

Author: **António Lourenço Ferreira** · License: MIT · Version: 1.2.3

---

## What it is

SSHield is a single Bash script that applies basic OpenSSH hardening step by step, asking for confirmation at every change: backup + a `99-hardening.conf` drop-in, SSH port 2222 (plus the SELinux `ssh_port_t` label where it applies), no root login, key-only authentication, `sshd -t` validation plus a UFW or firewalld rate-limit before restarting, a check of the active config, and closing port 22 only after you confirm a second session on 2222. Every step that edits sshd configuration then checks the effective state with `sshd -T` (and, when the service was reloaded, that the port is actually listening) and restores the step snapshot if it differs from what was intended; with socket-activated SSH (`ssh.socket`) the `Port` directive is ignored, so the check follows the socket's `ListenStream` and listener instead.

Optional extras: UFW or firewalld with a `deny incoming` policy, SELinux port labelling, fail2ban (`sshd` jail), automatic security updates (`unattended-upgrades` or `dnf-automatic`/`yum-cron`), `MaxAuthTries 3`, `LoginGraceTime 30`, `X11Forwarding no`, `ClientAliveInterval`, `AllowUsers`, and an **Undo** option that restores the last backup.

The **Updates** menu offers three choices — `update` (index only), `upgrade` (install) and **both** — and records each operation so it can be reverted on its own.

A read-only **status** mode (✅/❌/⚠️) can be run from cron or CI with `--status` — it exits with 1 when any check fails and 3 when the report is inconclusive (without root only part of the configuration is readable). Exit codes: `0` everything checked and passing, `1` failing checks, `3` inconclusive (typically without root), `2` usage error or no sshd. It includes a read-only privilege-escalation audit: sudo with `NOPASSWD`/risky commands, SUID/SGID binaries, cron/timers writable by others, dangerous capabilities, `/proc/sys` kernel settings (`kptr_restrict`, `dmesg_restrict`, `perf_event_paranoid`, `ptrace_scope`, `protected_symlinks`), root processes running from writable paths and credentials/keys readable by others.

## Install

The repository is **private**, so there is no unauthenticated `curl | sudo bash`: `raw.githubusercontent.com` answers 404 without credentials. Install from a clone — the installer uses the `sshield.sh` beside it and needs no network:

```bash
git clone git@github.com:antonioferreira2/sshield-hardening.git
cd sshield-hardening
git checkout v1.2.3           # the release the installer pins
sudo bash install.sh          # /usr/local/bin/sshield, for every user
sshield --help
```

No SSH key on this machine? Use the GitHub CLI, which also clones over HTTPS:

```bash
gh auth login
gh repo clone antonioferreira2/sshield-hardening
cd sshield-hardening && sudo bash install.sh
```

Without root, for your account only (goes to `~/.local/bin/sshield`, which `~/.profile` already puts on PATH):

```bash
bash install.sh --user
```

Installing on a server you have not cloned to — copy both files; the installer takes the `sshield.sh` next to it:

```bash
scp install.sh sshield.sh you@server:/tmp/
ssh you@server 'sudo bash /tmp/install.sh'
```

If you would rather not clone, `install.sh` also downloads `sshield.sh` itself when `GH_TOKEN` (a token with **Contents: read**) is set, or when `gh` is authenticated and you run it with `--user`; it explains these paths and fails cleanly if it cannot reach the repository.

Either way the installer installs the tag it pins (`v1.2.3`), not whatever `main` holds: it checks the SHA-256 of `sshield.sh` first and refuses to copy anything that does not match, so a clone on another commit, a corrupted download or a tampered file is reported instead of installed.

To uninstall: `sudo rm -f /usr/local/bin/sshield` (or `rm -f ~/.local/bin/sshield` for a `--user` install). No dependencies to install: it uses `whiptail` (or `dialog`) when available and falls back to a plain text menu.

## Usage

```bash
sudo ./sshield.sh              # interactive menu (English by default; option 14 switches language)
sudo ./sshield.sh --dry-run    # simulation: shows everything, changes nothing
./sshield.sh --dry-run --sim-distro almalinux  # simulate the RHEL family (dnf/firewalld/SELinux) anywhere
sudo ./sshield.sh --status     # status report only (works without root, but exits 3: it cannot check everything)
sudo ./sshield.sh --vectors    # recap of the six escalation vectors, with each one's state
sudo ./sshield.sh --cancel-guard  # drop a pending anti-lockout restore once you confirmed access
sudo ./sshield.sh --restore-guard /var/backups/sshield/<snapshot>
                               # what the guard timer runs: restore that snapshot, reopen 22
sudo ./sshield.sh --lang pt    # start in Portuguese (en|pt|fr|es; English by default)
sudo ./sshield.sh --version
sudo ./sshield.sh --help
```

The interface is **English by default**, with `pt`, `fr` and `es` selectable (`--lang` or option 14 in the menu, which cycles en → pt → fr → es). The menu, dialogs, status report, escalation audit and monitor are translated into all four languages, including the whiptail buttons; a string without a translation falls back to English.

Before every step that writes anything the menu shows a **unified diff** (`diff -u`) of what is about to change — the `99-hardening.conf` drop-in, `sshd_config` when the `Include` line has to be added, and the `ssh.socket` override — and only writes after you confirm; when nothing changes it says so, and `--dry-run` prints the same diff without writing.

The optional **anti-lockout guard** is a `systemd-run` timer (600 s, `SSHIELD_GUARD_SECONDS` to change it) scheduled before a step that could cut your access. When it fires it runs `--restore-guard <snapshot>`, which puts that snapshot back, reopens port 22 in the firewall and reloads sshd; `--cancel-guard` drops the timer once you have confirmed a session on the new port.

## Live monitor

An `htop`-style dashboard built into the same file that is **read-only** — it changes nothing and needs neither root nor extra dependencies:

```bash
./sshield.sh --monitor              # refresh every 2 seconds
./sshield.sh --monitor --interval 1 # every second
```

It shows total CPU (sparkline history and per core), memory and swap, disk (`/`) with read/write per second, per-interface network rates, the top CPU processes (USER, CPU%, MEM%, command), an **ACTIVE** line that follows the `sshield.sh` process tree (including the child command currently running, e.g. `apt-get`/`dnf`) and an **ESCALATION** line summarising the privilege-escalation vectors found. The escalation audit takes a few seconds (measured: ~3.7 s on a server with ~2k processes), so it runs in the background about every 60 s: the dashboard never waits for it — it shows `audit in progress…` while the first one runs and switches to the result as soon as it is ready.

Keys: `q` quit, `+`/`-` change the interval, `r` clear the history. On a server, run it in another terminal or a `tmux` split (`Ctrl-b %` or `Ctrl-b "`), but the script never creates a `tmux` session — without an interactive terminal it prints **one** frame and exits. `--dry-run` does not affect it: the monitor is read-only anyway.

## Before you start

1. **Make sure you have an SSH key** in `~/.ssh/authorized_keys` for the user you administer with. SSHield blocks steps 3 and 4 if it finds none — check it yourself too.
2. **Open a second test session** on port 2222 before closing port 22. Step 7 only runs after you type the new port, and existing sessions stay up.
3. **Have console access** to the server (provider panel, IPMI, recovery) as a safety net.
4. The script only writes `99-hardening.conf` and, when needed, comments conflicting lines in earlier `sshd_config.d/` files. Before touching anything it snapshots the current state under `/var/backups/sshield/` (`cp -a` of `sshd_config` and `sshd_config.d/`; no `rsync` required).

## Safety

- Refuses to change anything without root.
- Always validates with `sshd -t` before restarting; on failure it restores the snapshot and restarts with the previous configuration. If the restore itself fails, it says so and prints the backup path instead of leaving the system half-applied.
- Confirms the effective state after each step (`sshd -T`, plus the listening port after a reload) and restores the snapshot on any divergence; in `ssh.socket` mode it checks the socket's listener instead of the `Port` line, which that unit ignores.
- Opens the new port in UFW/firewalld **before** touching the firewall and labels it in SELinux.
- Detects socket-activated SSH and creates the `ListenStream=2222` override instead of silently failing.
- Checks `sshd_config.d/*.conf` precedence (first value wins) and fixes conflicts such as `50-cloud-init.conf`; if you decline, the step stops instead of pretending the option took effect.
- Logs everything to `/var/log/sshield.log`.

## Compatibility and testing

On start-up it detects the distribution from `/etc/os-release` and adapts menus, messages and tools:

- **Debian family** (Ubuntu, Debian, Linux Mint, Pop!_OS, …): `apt`, `ufw`, `unattended-upgrades`.
- **RHEL family** (RHEL, CentOS Stream, AlmaLinux, Rocky, Fedora, Oracle Linux): `dnf` (or `yum`), `firewalld`, SELinux (`semanage port -a -t ssh_port_t`), `dnf-automatic`/`yum-cron`.
- Only the extras that make sense are shown: firewall when one exists (or can be installed), SELinux only when it is active.

Validated on **Ubuntu 22.04** and **Rocky 9**: the self-test runs in CI on real disposable containers for both, with socket-activated SSH on Ubuntu 24.04 and with real `dnf`, `firewalld` and SELinux tooling on Rocky 9 (no `--sim-distro`). Debian has only been exercised in `--dry-run` with `--sim-distro`. On other distributions it warns and changes nothing.

> **Honest note:** `bash -n` and `shellcheck` clean, `--dry-run` on a real Ubuntu 22.04 server, and `sshield_selftest.sh` passing end to end in disposable systemd containers (Ubuntu 22.04 with `ssh.service`, 24.04 with `ssh.socket`, Rocky 9 with `dnf` and `firewalld`) and in CI. It has never been applied for real to a production server: closing port 22 and the lockdown step have only run in throwaway containers, so try it on a VM first.

## Continuous integration

`.github/workflows/ci.yml` runs on every push to `main` and on pull requests:

- `gitleaks` over the whole history (blocking; anything it finds is printed with the value redacted).
- `bash -n` and `shellcheck -x --severity=warning` on `sshield.sh`, `install.sh` and `sshield_selftest.sh` (both blocking).
- `sshield_selftest.sh --with-lockdown` inside throwaway systemd containers: **Ubuntu 22.04** with `ssh.service` and **Ubuntu 24.04** with `ssh.socket` (socket activation; the job fails if the socket is not active), plus a separate **Rocky 9** job that exercises `dnf`, `firewalld` and SELinux for real instead of relying on `--sim-distro`.

Nothing runs against a real server: the repository is mounted read-only in the container and the transcript is uploaded as a build artifact.

To run the same self-test locally with Docker (it does not touch your machine):

```bash
bash .github/scripts/run-selftest-in-container.sh 22.04
bash .github/scripts/run-selftest-in-container.sh 24.04
bash .github/scripts/run-selftest-in-container.sh rocky9
```

It pulls `jrei/systemd-ubuntu:<version>` for the Ubuntu versions and `geerlingguy/docker-rockylinux9-ansible` (falling back to `rockylinux:9`) for `rocky9`, needs a Docker daemon you can use, writes the logs to `ci-logs/<version>/` (git-ignored) and exits non-zero when the self-test reports failures.

### Pre-commit hook

`.githooks/pre-commit` scans the staged changes with `gitleaks`, so a secret is refused before it becomes a commit instead of only in the CI run after the push. Enable it once per clone:

```bash
git config core.hooksPath .githooks
```

It needs `gitleaks` on the PATH; without it the hook warns and lets the commit through, so CI is still the backstop. `git commit --no-verify` skips it for a single commit. Findings are redacted — rule, file and line, never the value — and the scan is `--staged`, so only what the commit would add is read.

## System updates

Menu → **Updates** (or `Extras → System updates`):

| Choice | What it does | Revert |
|--------|--------------|--------|
| `update` | Refreshes the package index only (`apt-get update` / `dnf makecache`) | Nothing to revert — no packages installed |
| `upgrade` | Installs the updates (`apt-get upgrade` / `dnf upgrade`) | Saves the previous versions and installs them again |
| **both** | `update` followed by `upgrade` | Reverts like `upgrade` |

Before each operation the script writes `pkgs.before` (every installed version) to `/var/backups/sshield/pkg/<date>-<action>/`, with a `meta` file (`action`, `date`, `record`). Reverting (`Revert an operation`) uses `dnf history undo <id>` on the RHEL family and `apt-get install --allow-downgrades pkg=version` on Debian. Under `--dry-run` everything is logged without changing the system.

## Undo

Menu → **Undo (restore backup)**. It first saves the current state as `pre-undo-<date>`, restores `sshd_config` and the `sshd_config.d/` files from the last backup, removes the drop-in and the `ssh.socket` override, validates and restarts (if validation fails it goes back to the `pre-undo` state). UFW/firewalld and fail2ban are not uninstalled, and package updates are reverted from the **Updates** menu instead.

## Screenshots

The console, as it looks in a throwaway Ubuntu 24.04 container (read-only runs; nothing was applied):

![Main menu](screenshots/01-menu.png)

![Status report](screenshots/02-status.png)

![Escalation vectors](screenshots/03-vectors.png)

Self-test summary — `sshield_selftest.sh --with-lockdown` in the same container. The number of checks depends on the distribution (the RHEL family runs a few extra firewall ones), so the criterion is the outcome, not the total: every check must pass and none may fail.

![Self-test summary](screenshots/04-selftest.png)

## License

MIT. No warranty: test before using it in production.
