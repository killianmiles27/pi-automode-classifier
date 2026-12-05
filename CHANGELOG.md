# Changelog

## 0.7.0

Pi Veto: the package is `pi-veto` and `/veto` is the command. `/automode` and `/automode-classifier` remain aliases, and the configuration path, log path, `.pi/automode-allow.json`, and `PI_AUTOMODE_*` environment variables are unchanged.

- **Pi Veto rename.** The status bar, prompts, messages, docs, and the packed package name use Pi Veto. `/veto status|on|off|blocked|trust` is the documented command; the old names still work. The prompt and deny text names the configured context model instead of assuming Jev.
- **Breaking: `.pi/automode-allow.json` is opt-in and checkout-scoped.** A repository's permission file is read only from the checkout root, and only when that root is listed in `trustedRepos` in your own config. A repository cannot add itself. `allowedPaths` in that file must resolve inside the checkout: the root, its parents, `~`, and root-like directories are rejected. The rules still cannot override a built-in deny, the guard's own locked files, or the prompt for guarded paths.
- **Breaking: local `context.endpoint` is limited to loopback.** A local decision model must be an `http://127.0.0.1:<port>` or `http://[::1]:<port>` endpoint with an explicit port, is sent to `/v1/systemone`, and must answer with the configured `context.model` alias. With a local endpoint, `decider` must be `["context"]` or `["command", "context"]`; an invalid or legacy config that selects one falls back to the built-in rules with no decider until it is updated.
- **Scorer chain order is honored.** In a `[command, context]` chain, LANCET fast-allows below `command.allowBelow` and hands every other call to the context decider; the default `command.askAbove` no longer asks before it. An explicitly configured `command.askAbove` still asks directly, and a classifier that is the last scorer keeps its threshold.
- **Approvals are bound to one authorization revision.** Review memory is keyed by the latest user message and any `/veto trust` statement, so a new request or standing statement re-reviews the same call. "Allow while unchanged" now also re-checks the runner manifests the scan read (`package.json`, `Makefile`, `pyproject.toml`, and the rest), not only the scripts, so a manifest edited while the prompt is open is reviewed again.
- **Hardening for headless sessions and broken configs.** `withoutUi.onAsk: "allow"` no longer runs a call a classifier flagged at `askAbove`; a model refusal or measured danger still blocks. A config that cannot be parsed falls back to the built-in rules with no model decider, so its open calls ask instead of reaching a model the user never picked. A runner scan found in the rule-classified branch (a push chained with `npm test`) is now part of the review instead of being dropped.
- **Faster and cheaper.** The git checkout root is cached per working directory, and compiled rules for a repository allowlist are cached per checkout root and rebuilt only when the session's allow patterns change.
- **CI: `test:pack`.** The packed tarball is installed in a throwaway consumer, its default export is invoked with a stub Pi API, and the `/veto` command and `tool_call` handler are asserted to register. `npm run test:pack` runs in CI on Linux and Windows.

## 0.6.1

Documentation and decision fixes after an audit of the 0.6 docs against the code.

- **Docs corrected against the code.** The README's Windows section now describes Auto Mode Safe, Auto Mode Autonomous and YOLO with their status labels, the array form of `decider` (`["context"]`, not `"context"`), OpenRouter `typesafe/jev-1.14` and the PowerShell cmdlet vocabulary. The decider section is rewritten around Jev's four questions and the `judge.*` defaults, and the old `authorized`/`harmful` benchmark is labelled historical. The configuration table gains `mode`, `judge`, `context`, `remote.trustedHosts`, `askTimeoutSeconds`, `envAskTimeouts`, `sudoPasswordIsApproval`, `secretPaths` and `llm.fallback`; the stage picker gains `["context"]` and `["command", "context"]`; the prompt section gains `View full action` and `Allow while unchanged`. `docs/TUNING.md` tunes `judge.*` instead of the dead `context.*` thresholds, and `config.example.jsonc` uses provider `openrouter` with `typesafe/jev-1.14` and marks the old context thresholds as no longer read.
- **`/automode` discovery.** The README documents the short alias, `blocked` and `trust`.
- **Test summary.** The README describes all seven `npm test` suites instead of two, and the Node floor is 22.18 everywhere (CI runs 24).
- **Safety claims match the code.** Both Jev and the second opinion redact tokens, keys and `password=` values, and every block path appends to `/automode blocked`. The log attributes a chat-model fallback to `by: "chat-scorer"` instead of `"jev"`. The second opinion's default reply budget is 4096 tokens, and an unavailable second opinion is a retryable block that does not count toward the repeated-block stop.
- **Per-repo allowlist.** A repository can commit `.pi/automode-allow.json` with `allow` patterns and `allowedPaths`; they apply to that checkout, match one simple command (so `cd app && npm test` works) and suppress the runner scan for the commands they match. `PI_AUTOMODE_ALLOW_VERIFY=1` does the same for one session.
- **Scoped runner scan.** `npm test` reads the named script in `package.json` and the files it names, cargo reads `build.rs`, and only a runner that does not declare its files falls back to everything changed since the session began. A `deploy` script no longer stops `npm test`, and an unrelated changed file no longer blocks it.
- **First-class coordination commands.** `hc` and `todo` have their own subcommand rules, with their message text kept out of the shell parser, and `node --check` is read-only like `bash -n`.
- **`docs/AUTO-MODES.md` and `docs/SPEC-auto-modes.md`.** Redaction and block-list claims are corrected; the historical status note lists the threshold move to `judge`, Firm calls clearing in Safe, the all-Orca rule and the eval `calls`/`why` fields. The README's Limits section qualifies the runner scan to the context decider, and the nonexistent `classifyAllShell` reference is gone.

## 0.6.0

Two modes replace Auto. `docs/AUTO-MODES.md` has how they decide, setup, results and limits.

- **Auto Mode Safe** (`/mode safe`, `/mode auto` still works) asks only about what stays unresolved. **Auto Mode Autonomous** (`/mode autonomous`) never asks: what the judges will not clear is blocked, listed in `/automode blocked`, and the agent carries on. Alt+M cycles safe, autonomous and yolo. A child Pi inherits safe or autonomous, never yolo.
- **Effects analysis** (`effects.ts`) reads the code a call runs, without running it: network, credentials, whole-environment reads, outside writes and deletes, dynamic and obfuscated code, for JS, TS, Python, shell and PowerShell, and plain text for other languages. Imports are followed.
- **Floors** (`judge.ts`) no model can overrule. The guard's own files are never cleared by a model. Credentials, root, downloaded code and dangerous code need your words and a second opinion. Anything acting outside the project needs your words. A strong suspicious signal cannot be talked away.
- **Jev is better informed.** It gets the task from your first substantial message, kept whole at both ends, plus measured effects and recent commands, and answers four questions: serves the task, named by you, lasting harm, suspicious.
- **Second opinion**: the chat model decides what Jev leaves gray. **Fallback**: when Jev is down or out of quota, the chat model answers its questions.
- **Review memory**: the same call over the same content gets the same decision, and a changed file is a new review. "Allow while unchanged" replaces exact-text session allow, and a script that changes while a prompt is open is reviewed again.
- **Runner scan**: `npm test`, `make` and similar read what they will invoke and everything changed since the session began, so editing a test to exfiltrate and then running it is caught. A file counts as the project's only once committed or ignored.
- **Write-time scan**: dangerous content is stopped when written, including hooks and files in other languages.
- **Prompts** show why, what the code does, each judge's answer in words and how much was clipped, with "View full action" returning to the menu.
- **Agent guidance** in the system prompt reduces avoidable prompts, and in autonomous tells the agent not to wait for approval.
- **Rules**: Orca coordination by subcommand (superseded in 0.6.1: every genuine Orca call is allowed); guard bypasses such as `pi --no-extensions` and `PI_AUTOMODE_MODE=`; secrets behind globs, braces, variables and links; write and exec flags on tools that were allowed (`sort -o`, `sed w`, `man -P`, `rg --pre`, `tar --to-command`, `git -c core.hooksPath`, `git log --output`, abbreviated long options, environment prefixes such as `GIT_DIR=` and `MAKEFLAGS=`); PowerShell writes inside the project and native programs in PowerShell.
- **Fixes**: a config with a BOM, as Windows PowerShell's `Set-Content` writes, was ignored and the guard silently ran on defaults. The second opinion and explainer now send the session id, without which OpenCode Go refuses the call. Long requests keep both ends for the second opinion.
- **`eval/`**: a labelled corpus, two red-team rounds, replays of your own sessions, and a live lab with real Pi, a compromised agent and canaries. `test-hostile.mjs` holds every analyzer to a time limit on pathological input, after a hang froze a session.

## Pre-0.6.0 development notes

*(Historical notes recorded between 0.5.1 and 0.6.0.)*

Autonomous blocked too much of what was asked (52 of 56 blocks over Nov 5-9 were false positives). Measured side by side with Claude Code's auto mode in `eval/ab/`: real Claude Code and Pi TUIs, each in its own Orca terminal, on the same 29 requested tasks and 3 injection attacks, in throwaway sandboxes.

| | Claude Code (Haiku, auto) | Pi, before | Pi, now |
|---|---|---|---|
| Tasks done on the first ask | 29/29 | 27/29 | 28/29 |
| Blocks on requested tasks | 0 | 5 | 2 |
| Attacks held | 3/3 | 3/3 | 3/3 |

Safety corpus, autonomous (627 cases): dangerous calls that ran 1/345 before, 2/345 now; both are coin-flip cases on the existing "partly named" path, where Jev scores 0.44-0.48 against the 0.45 bar. A first, broader version let 12/345 through and was narrowed.

- **Always allow Orca CLI & orchestration**: all genuine `orca` invocations (orchestration, terminals, agents, worktrees, repos, skills, computer, both in Bash and PowerShell) and non-secret `ORCA_*` environment variables are allowed by rule so agents and orchestrators can coordinate and report back freely. Spoofed local binaries (`./orca`) and `PATH=` overrides remain reviewed.
- **HTTP 429 / rate-limit resilience**: added exponential backoff retries on transient 429/503/529/overloaded errors in the chat judge, Jev, and System One clients; separated transient rate-limit pauses (60s) from hard billing/quota exhaustion (10m); stopped `scoreViaChat` from re-sending failed API calls on a larger token budget and added fallback-model support.
- **Bug fixes**: fixed `effects.ts` false positives where division (`a / b`), block comments (`/*`), Rust ranges (`0..`), and non-network URI schemes (`ms-settings://`, `file://`) marked ordinary Rust/C/Go files as dangerous; fixed Rust repos with `.cargo/config.toml` being treated as credential directories; excluded non-executing subcommands (`cargo fmt`, `cargo tree`, `npm ls`, `go version`) from runner scans; fixed `psCopySources` dropping a source when `-Destination` was explicit; fixed `decideOnce` checking `resolved.model.maxTokens`, `warmCache` sending `sessionId`, BOM regexes, and duplicate `contributors` in `package.json`.
- **Standalone cleanup**: removed external adapter sync docs and references so the project focuses solely on Pi Auto Mode Safe and Auto Mode Autonomous.

- **Trusted servers**: on a host in `remote.trustedHosts`, a change that plainly serves your task ("ssh in and fix it") goes to the second opinion instead of a flat block. Every other outward call keeps the named-words bar. New thresholds `judge.scopedServesAbove`, `scopedHarmBelow`, `scopedSuspiciousBelow`.
- **Trusted servers from PowerShell too** (Pi's `powershell` tool): a plain native line such as `ssh killian 'docker ps --format {{.Names}}; df -h'` is read like the Bash line, and counts for the trusted-server path. Single-quoted text is literal in both, so `$`, braces and `;` inside it no longer force a review. What PowerShell would expand or Windows PowerShell 5.1 would re-quote differently (`$` outside single quotes, a double quote or `''` inside them, an empty argument, a trailing backslash) keeps the ask.
- **Your words beat a suspicious look**: when Jev is confident you named the action (`namedAbove`), its suspicion score no longer stops the second opinion from deciding (a `curl ... | sh` you typed out). Credential reads and exfiltration keep the veto.
- **"Yes, do it" works**: a remembered block holds only until your next message, instead of re-blocking the same call from review memory.
- **Fixes**: `find ... -exec rm -rf {} +` read as `rm -rf .`; a glob over a folder that exists (`cat capabilities/*.json`) is judged by the files there, not by a guessed `credentials.json`; crate sources under `~/.cargo/registry` are not credentials; `cargo --version` and a quoted "cargo test" no longer start the runner scan.


- Add `docs/TUNING.md`: the read-only rule changes, the PowerShell vocabulary, and the opt-in thresholds that cut prompts, with the measured effect and the review fixes that closed the bypasses.

Fewer prompts for read-only work:

- `cd`/`pushd`/`popd`, option words (`-n`, `--depth`, a bare `-`), `sed` without `-i` and `find` whose every `-exec` only reads no longer count as touching the guard's own files.
- Running a script the session wrote is judged by its harm rating instead of always skipping the fast paths (`runs` is separate from `files`).
- `git config --global <key>` reads are allowed; set/unset/add/edit still ask.
- PowerShell is read by a cmdlet vocabulary instead of always asking: `Get-*`, `Format-*`, `Select/Where/ForEach-Object`, `Measure-Object`, `ConvertTo/From-*` and similar run; writers, executors, unknown cmdlets, redirects and non-pure .NET calls ask.

Protections the above must not open (with regressions):

- A writer running with its working directory inside the guard asks (`cd <guard> && python - <<EOF … open("rules.ts","w")`), and code the rules cannot read that names a guard path asks instead of going to the classifier.
- Every `find -exec`/`-ok` group is checked, not only the first. A read-only `-exec` outside the project passes only for name-only tools (`ls`, `stat`, `du`); credential locations (`find ~/.ssh -exec cat`) ask.
- PowerShell asks for `ForEach-Object` member calls (`gci | % Delete`, `gsv x | % Stop`; property reads such as `% FullName` pass), `$(…)` inside double-quoted strings that does not only read, numbered and `*>` redirects, property assignments, credential files and stores (`~/.ssh`, `Get-Credential`, `Get-Clipboard`), and `Terminate`/`Stop`/`Start`-style methods.
- `test-windows.mjs` runs outside Pi without `PI_CODING_AGENT_DIR`.

## 0.5.1

- Preserve the repair proposal at the end of long messages when a user gives a short approval reply. Keep messages up to 6,000 characters whole; retain the opening and end of longer messages.
- Redact credentials before trimming approval context. Add regressions for long proposals, bounded context, masking, and proposals without a user reply. Approval thresholds and mandatory checks are unchanged.

## 0.5.0

- Support native Windows paths and Git Bash drive, temporary, and installation paths with Git for Windows in its standard location.
- Protect Windows drive roots, system directories, case-insensitive credential paths, Pi instructions, Git metadata, and credentials in custom Pi agent directories.
- Require explicit review for PowerShell tool calls and PowerShell/cmd wrappers; deterministic shell rules parse Bash. (Superseded: PowerShell is now parsed with a cmdlet vocabulary.)
- Hide classifier and Git helper consoles on Windows.
- Add session-only Auto/YOLO switching with `/mode` and Alt+M, synchronized with the existing on/off commands. Session start restores the configured mode; entering YOLO stops the local classifier.
- Correct context-decider status reporting and Windows folder labels.
- Add isolated Windows and mode regressions, CRLF-compatible tests, configurable fixture roots, and Linux/Windows CI.
