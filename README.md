# SSH Authentication Audit

A read-only Python portfolio tool for reviewing SSH authentication evidence.
It imports `sshd -T` output or structured Nmap XML, and optionally collects
effective configuration for one explicit local connection context. It does not
scan networks, attempt logins, modify SSH policy or reload a daemon.

This is a standalone redesign of an earlier operational audit workflow. All
examples use synthetic identities and documentation IP addresses; no company
inventory, scan results or private configuration is included.

## Evidence flow

```text
Imported sshd output + supplied context --+
                                        +-> bounded parser -> JSON report
Explicit local sshd -T -f ... -C ... ----+

Imported Nmap XML -> structured methods -> probe observations (never a clean bill)
```

The two evidence kinds remain separate: a probe's advertised methods are not
the same thing as effective configuration or a successful user login.

| Result | Meaning |
| --- | --- |
| `review_required` | Password or keyboard-interactive is enabled/reported; review policy and MFA |
| `password_directives_disabled` | Both directives are `no` in the supplied effective output/context only |
| `inconclusive` | Missing effective directives without a positive review signal, or insufficient probe evidence |

No result means “secure”, “compliant” or “no vulnerabilities”. Enabling a
directive does not prove standalone password login: `AuthenticationMethods`,
PAM, account/access rules and MFA can constrain authentication further.

## Offline examples

Python 3.10+; no pip dependencies or credentials required:

```bash
python3 -m audit effective --input examples/effective.txt --context examples/context.json
python3 -m audit nmap --input examples/probe.xml
python3 -m unittest discover -s tests -v
```

The synthetic probe deliberately returns `review_required` and exit code 1.
Exit codes: **0** = both effective password directives disabled, **1** = review
or inconclusive, **2** = invalid input or failed collection. Code 0 is not a
security certification. Native tests explicitly skip if OpenSSH is absent;
the Docker sequence includes it.

## Optional local collection

Only collect a configuration you are authorized to read. The config path must
be absolute, explicit and a regular non-symlink file. A matching confirmation
is mandatory; there is no sudo, remote connection or fallback to the host's
default config.

```bash
python3 -m audit collect \
  --config /absolute/path/to/local/sshd_config \
  --context examples/context.json \
  --confirm COLLECT-server-01.lab.example.com
```

Collection calls `/usr/sbin/sshd -T -f CONFIG -C CONNECTION_SPEC` with an argv
list and timeout. `-T -C` evaluates Match rules for the supplied context; see
the [OpenSSH sshd manual](https://man.openbsd.org/sshd.8). No SSH listening
socket is opened. Privilege/key/config prerequisites may cause collection to
fail; failure is never converted into a clean result.

The context includes the target label, user, **client** hostname/address and
server local address/port. The target label is not a destination and does not
establish host identity. See [operations](docs/operations.md) before interpreting
results or adapting collection to a real host.

## Isolated native verification

```bash
docker --host unix:///var/run/docker.sock build --label portfolio.project=ssh-auth-audit \
  -t portfolio-ssh-audit:lab .
docker --host unix:///var/run/docker.sock run --rm --network none --read-only \
  --tmpfs /tmp:rw,noexec,nosuid,size=32m --cap-drop ALL \
  --security-opt no-new-privileges --label portfolio.project=ssh-auth-audit \
  portfolio-ssh-audit:lab
```

Ubuntu 26.04 tests run non-root with no host mounts, public ports or external
network. Temporary fixture host keys/configs are generated in /tmp, then deleted
by the tests. No host SSH configuration is modified. The image/build cache stays
local after the container is removed. The image is test-only, not a server
template; do not deploy its package-generated host keys.

See [verification](docs/verification.md), [design](docs/design.md) and
[security boundaries](SECURITY.md). The repository is independent of the Linux
baseline repo: this tool observes evidence; baseline changes configuration.

## Author

Tran Phu Hung · [hungtp-runner](https://github.com/hungtp-runner)
