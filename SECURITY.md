# Security boundaries

- No scanner, login attempt, password guessing, remote execution, config write,
  service reload, package install or automatic remediation is implemented.
  Docker image construction installs public packages only inside the image.
- Use only evidence/configuration you are authorized to access. Imported files
  are bounded to 1 MiB and never executed. XML permits only the inert bare
  `<!DOCTYPE nmaprun>` declaration, rejecting internal/external DTDs, entities,
  UTF-16/32 and malformed XML. This parser is not a general XML processing service.
- Local collection requires a trusted config and native OpenSSH binary. A config
  may contain Include paths and references outside its own directory; reviewing
  only its top-level filename is not enough. Do not feed arbitrary third-party
  configs into privileged OpenSSH. No privilege escalation is performed.
- The collector passes argv directly, without a shell, validates connection
  fields and suppresses raw collection stderr in normal CLI failures. It has a
  ten-second subprocess timeout. Captured native output is parsed with the same
  size limit after collection; trusted local config is a prerequisite, not an
  application sandbox for adversarial configs.
- On-disk `sshd -T` output may differ from a running daemon's config, startup
  command-line overrides, environment, version/build or loaded state. Do not
  infer a live authentication outcome from this report.
- One context is not all users, groups, sources or server endpoints. Imported
  evidence is not cryptographically attested; a supplied context does not prove
  that the evidence was actually collected with those arguments.
- Reports retain target/client identity and authentication policy. Store private
  reports under an ignored mode-0700 local/ directory with mode-0600 files, and
  redact them before sharing. CLI umask does not protect files a parent shell
  already opened for redirection.
- Temporary native-test keys are lab fixtures only. Never use them for real
  infrastructure or publish a built test image as a production SSH server.

This is not a CIS benchmark, penetration test, vulnerability scanner or MFA
strength assessment. An enabled method is a review signal, not proof of a flaw.
