# Security Policy

## Scope and Threat Model

Pi Veto is a **tool-call permission guard** for the [Pi](https://pi.dev) coding agent. **It is not a sandbox.**

- It reviews tool calls made by the agent (shell commands, file writes/edits, credential reads, and runner invocations) using deterministic rules, static code-effects analysis, optional local/hosted decision models, and a chat second opinion.
- It does **not** isolate processes, guard `!` commands you type directly, audit pre-existing malicious code already committed to a repository you opened, or prevent data exfiltration through ordinary allowed network channels.
- For untrusted repositories or unattended runs, pair Pi Veto with OS-level or container isolation and least-privilege credentials. See [docs/AUTO-MODES.md](docs/AUTO-MODES.md#what-it-does-not-protect-against) for known exclusions.

## Supported Versions

| Version | Supported |
| --- | --- |
| `0.7.x` | Yes |
| `< 0.7.0` | No |

## Reporting a Bypass or Vulnerability

If you find a rule bypass, parser discrepancy, path-confinement issue, or secret-masking leak:

1. **Do not** open a public issue with an active exploit if it affects users in default configurations.
2. Report it privately via [GitHub Security Advisories](https://github.com/killianmiles27/pi-veto/security/advisories/new).
3. Include the Pi Veto version, OS/shell (Linux, macOS, or Windows + Bash/PowerShell), the minimal command or fixture that reproduces the bypass, and the expected vs. actual verdict.

Confirmed bypasses are added as regression tests (and red-team eval cases where applicable) alongside the fix.
