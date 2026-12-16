# Verification

## Local results — 2026-12-16

- Controller Python 3.12.3 / OpenSSH 9.6p1: **25 tests passed**, none skipped.
- Ubuntu 26.04 container Python 3.14.4 / OpenSSH 10.2p1: **25 tests passed**,
  none skipped, including all four native tests.
- Container used a named non-root lab account at UID 65532, read-only root,
  bounded /tmp, no capabilities, no-new-privileges and no external network.
  An initial image lacked a passwd entry for that UID; adding the lab account
  fixed native key-generation prerequisites without increasing runtime privileges.
- Offline CLI fixtures returned expected code 0 for disabled directives and
  code 1 for the synthetic probe's review signal. Code-2 failures are covered
  by CLI tests. No scan/login/service reload was performed.

Disposable containers were automatically removed; local image/cache remains.
These are local results, not a claim of a passing remote CI run or production
assessment. No company source file or server configuration was changed.

Tests are synthetic and do not scan networks or attempt authentication. Pure
Python checks cover context validation, report semantics, incomplete evidence,
structured XML, malformed/oversized input, XML entity/DTD rejection, confirmation
guards, subprocess argv and sanitized CLI exit/error behavior.

Four native OpenSSH tests generate temporary Ed25519 host keys/configurations,
then call real `sshd -T -f ... -C ...` to check:

- Match User plus source Address select different effective policies;
- Match LocalPort honors the supplied destination port;
- an earlier Include value takes precedence over a later global value;
- invalid native configuration fails rather than becoming a clean report.

Native tests are explicitly skipped if OpenSSH/keygen is unavailable. The
Ubuntu 26.04 Docker test installs them and runs non-root without network, host
mounts, ports or capabilities. It uses a read-only root filesystem and temporary
/tmp. The base image digest is pinned; apt packages are not immutable snapshots.

Not verified: real server inventory coverage, running-daemon parity, actual SSH
login/PAM/MFA outcomes, remote collection, Nmap execution or security/compliance
certification. None is implied by the native configuration checks. CI config
alone does not establish that a remote workflow has passed.
