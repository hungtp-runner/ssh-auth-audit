# Operator guide

## Evidence before interpretation

1. Confirm authorization, intended server and review scope. Do not use this repo
   as authorization to scan corporate or public IP ranges.
2. Prefer collecting effective configuration on the intended host with the same
   OpenSSH binary/build/config and relevant startup overrides as its daemon.
   This collector does not discover those overrides or identify the running host.
3. Supply the actual client user, resolved hostname/address, destination local
   address and port. NAT/proxy source changes and account/group state can alter
   Match behavior. `client_host` is not the server hostname.
4. Repeat for each relevant approved connection context. This version accepts
   one context per invocation; coverage and inventory are operator-managed.
5. Review the JSON directives and limitations, then compare to your own policy.
   Do not turn `review_required` directly into a remediation command.

For imported `sshd -T` output, --context is operator-supplied metadata and is
not independently verified. Preserve the original approved collection command,
timestamp and host identity separately in a restricted evidence store. A config
file is not the same thing as expanded `sshd -T` output; do not pass raw Include/
Match syntax to the `effective` mode.

The native collector is Linux/OpenSSH-oriented and uses `/usr/sbin/sshd`.
It runs as the caller, never invokes sudo and never auto-selects `/etc/ssh`.
Failure to read host keys/includes is an error; arrange approved access outside
the tool. Review Include paths before using a local config. No account, key,
hostname, firewall, network or SSH daemon state is changed by the collector.

## Review outcomes

`password_directives_disabled` only describes two directive values in that
evidence/context. It says nothing about a daemon having reloaded the file,
public-key login success, root-access policy, PAM quality or vulnerabilities.

When a password-related method is enabled or advertised, inspect
`AuthenticationMethods`, account restrictions, allowed users/groups, PAM/MFA
and the actual intended login path before deciding it is a policy violation.
For example, `publickey,keyboard-interactive:pam` can be a deliberate multi-factor
sequence. The report preserves this string rather than guessing its strength.

Imported probe results refer only to that probe's source/user/time. They do not
establish global/default policy and do not cover every Match rule. Probe user/
source/time may be absent from the XML; do not invent that provenance. Nothing
in this tool performs a fresh scan to fill missing evidence.

## Reports and failure behavior

The CLI prints JSON to stdout and returns:

- 0: the narrow effective-directive disabled result;
- 1: review required or inconclusive;
- 2: invalid evidence/context, missing confirmation or local subprocess failure.

An offline fixture returning 1 is expected, not a test harness failure. If using
shell scripts, handle that result deliberately rather than hiding all nonzero
codes. Error messages do not echo raw evidence, paths or OpenSSH stderr; debug
prerequisites locally using approved tooling without pasting private output.

Keep real evidence/reports outside version control under restricted local/.
Shell redirection permissions are established by the shell, so set a private
umask/directory **before** redirecting. Only selected authentication directives
are emitted, but target identity and policy are still sensitive. Retention,
backups, integrity/attestation and redaction remain operator responsibilities.

If remediation is needed, use a separate reviewed workflow. This project has no
apply path, no service reload and no rollback operation because it changes no
server configuration.
