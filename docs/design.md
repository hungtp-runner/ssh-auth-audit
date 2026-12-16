# Design decisions

The reference workflow ran an Nmap authentication-method script and parsed
free-text output with substring matches. It separately collected `sshd -T` but
did not supply connection parameters, despite mentioning Match coverage. This
portfolio redesign addresses those evidence and interpretation gaps without
copying company inventories or scan results.

## Deliberate scope

- Offline analysis first; network discovery is not part of the executable.
- Optional **local** collection uses `-T -C` and explicit `-f`; no implicit scan,
  remote inventory traversal or SSH credential handling.
- A structured JSON report keeps probe/effective evidence separate and describes
  its provenance/limitations. Unknown evidence does not become a pass.
- Native tests create temporary configuration/keys, evaluate OpenSSH and verify
  Match/Include behavior without starting an SSH daemon.

Nmap's [ssh-auth-methods documentation](https://nmap.org/nsedoc/scripts/ssh-auth-methods.html)
classifies the probe as intrusive because it starts authentication with a user
name and may be logged. That is why importing existing approved results is
separate from permission to perform a new scan. This tool never invokes Nmap.

Only the structured `Supported authentication methods` table is interpreted;
the upstream [NSE source documents that XML shape](https://svn.nmap.org/nmap/scripts/ssh-auth-methods.nse).
Text-only script results, absent scripts, missing hosts, closed ports or empty
methods are inconclusive, not evidence of disabled password authentication.
The report is not a scan coverage inventory: hosts without usable observations
are not promoted into successful entries.

For effective output, both `PasswordAuthentication` and
`KbdInteractiveAuthentication` must be present for the narrow disabled status.
Other selected directives are preserved for review. `AuthenticationMethods`
can constrain enabled methods; keyboard-interactive may be PAM/MFA rather than
a weak password path. See [OpenSSH configuration semantics](https://man.openbsd.org/sshd_config.5).

Partial output that explicitly enables a password-related directive still
requires review; missing fields are reported alongside that positive signal.

No automated action is taken from an observation. Remediation requires a
separate change plan, access recovery path and post-change verification.
