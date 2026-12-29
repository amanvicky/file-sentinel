# Security Policy

file-sentinel watches file integrity in real time: SHA-256 baselines, live
change detection and a ransomware canary. It is a defensive tool for systems
you own or are authorised to defend.

## Reporting a vulnerability

Please report vulnerabilities privately through GitHub's private vulnerability
reporting for this repository (Security tab). Do not open a public issue for a
security problem, and never attach live malware, captured credentials, or
forensic logs containing third-party personal data.

Especially in scope:

- Ways to change watched files without detection (baseline poisoning, hash
  or timestamp tricks, race conditions, symlink/path traversal escapes)
- Ways the canary can be bypassed, disabled, or made to cry wolf so alerts
  get ignored
- Log injection or poisoning that could make alerts misleading or execute code
- Anything that makes the watcher itself destructive: deleting, encrypting or
  corrupting the files it protects

## Supported versions

The latest release on the main branch is supported. Fixes land there first.

## Responsible use

Run file-sentinel only on systems and files you own or have explicit
permission to monitor. It is not a substitute for backups or endpoint
protection, and a clean report is not proof a system is uncompromised.
