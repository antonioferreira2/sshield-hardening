# Security policy

SSHield rewrites `sshd_config`, restarts SSH and changes firewall rules on servers you
administer. A bug that can lock you out, fail to restore a snapshot, or leave a weaker
configuration than the one it reports is treated as a security problem, not a normal bug.

## What counts as a security problem

- **Lockout and rollback:** a step that can cut access without the documented guard,
  a snapshot that does not restore what it claims, a `--restore-guard` that reopens the
  wrong port, or an Undo that leaves the server in a state it does not report.
- **Weaker result than advertised:** a check that reports success while the effective
  configuration still allows password login, root login, or leaves port 22 open.
- **Input and path handling:** command injection through arguments, `AllowUsers`, port
  values or file names; unsafe temporary files; symlink or race conditions under
  `/var/backups/sshield` and `/var/log/sshield.log`.
- **Installer integrity:** a way to bypass the tag pin or the SHA-256 check in
  `install.sh` and get a different `sshield.sh` installed.
- **Leaked data:** credentials, keys, tokens or client addresses written to the log, a
  backup, the status report or a CI artifact.
- **Blind spots in the audit:** a privilege-escalation check that reports a vector as
  clean when it is present, so a real problem looks handled.

## What is out of scope

- Vulnerabilities in OpenSSH, the kernel, distribution packages, UFW, firewalld,
  fail2ban or SELinux — report those upstream. SSHield only configures them.
- Hosts that are already compromised, or an attacker who already has root: SSHield is a
  hardening script, not an intrusion detection system.
- Behaviour the README documents, such as restarting sshd, opening 2222 and closing 22.
- Hardening you did not enable: the extras are optional by design.
- Unsupported distributions — the script warns and changes nothing.

## How to report

Report privately through this repository's **Security** tab, **Report a vulnerability**
(a private security advisory). Do not open a public issue with the details, and do not
send live credentials, private keys, real hostnames or an unredacted `sshield.log`.

A useful report has:

- `sshield --version` output, the distribution and version, and whether SSH is
  socket-activated (`ssh.socket`);
- the menu step or flag involved, and whether `--dry-run` was used;
- what you expected and what happened, with the relevant `sshd -T`, diff or log lines
  redacted;
- whether a snapshot was restored, and the current state of port 22 and the drop-in.

If the private advisory form is not available to you, open an issue with no technical
details saying you have a security report, and a private channel will be arranged.

## Scope of support

- Only the latest release (currently `v1.2.3`) receives fixes; older tags are not
  patched.
- Supported: the Debian family (Ubuntu 22.04 and 24.04 are tested in CI; Debian only in
  `--dry-run`) and the RHEL family (Rocky 9 tested with real `dnf`, `firewalld` and
  SELinux). Other distributions are outside support: the script warns and changes
  nothing.
- This is a single-maintainer project with no response-time guarantee. Reports are
  handled on a best-effort basis, and fixes are released as a new tag with a matching
  checksum before details are published.
- Reporters are credited in the advisory unless they ask not to be.
