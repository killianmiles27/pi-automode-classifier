# Tuning for fewer prompts

Every prompt is a place the session stops. The rules already allow plain reads, builds and
tests; the changes below close the gaps where read-only inspection still asked, and the
thresholds loosen the model bands that were asking about routine work.

The rule changes and the PowerShell reader are on `main`. The thresholds are opt-in: they were
measured with one model pair (Jev 1.14 through OpenRouter, DeepSeek v4.1 Flash as the second
opinion), so measure them with your own models before you keep them. The context decider's default
connection is `context.provider` `openrouter` with `context.model` `typesafe/jev-1.14` and
`context.timeoutMs` 4000.

## Rules: what changed

These gaps turned read-only inspection into a prompt, and each one fired in ordinary review work:

| Before | Now |
|---|---|
| `cd <protected dir> && …` asked, because `cd`'s path argument was resolved like a write | `cd`, `pushd` and `popd` never count as touching a file |
| `sed -n`, `find -exec ls`, and any option word (`-n`, `--depth`, a bare `-` for stdin) were resolved as paths in the working directory | option words are not paths; `sed` without `-i` and `find` whose `-exec` only reads are read-only |
| Running a script the session just wrote skipped every fast path, because the run target was stored in `files` (write targets) | run targets are `runs`, separate from `files`: the harm rating decides, so `node test.js` or `./gen.sh` rated 4-7% harm runs without a prompt, and a harmful rating still asks |
| `git config --global user.name` (a read) asked as a change | only a set/unset/edit asks; reads of a key, `--get` and `--list` are allowed |
| Every PowerShell command was a critical, firm ask | a small vocabulary reads the command: read-only cmdlets allow, writers/executors/unknown cmdlets ask (see below) |

`sed -i`, redirects, `cp`/`mv`/`tee`, `sudo`, credentials, `curl | bash`, `find -exec <writer>`
and every write to the guard's own files still ask or are blocked exactly as before.

## PowerShell

`powershell` and `powershell.exe -Command` are parsed, not blanket-asked:

- allowed: `Get-*`, `Format-*`, `Measure-Object`, `Select-Object`, `Where-Object`,
  `ForEach-Object`, `Sort-Object`, `Group-Object`, `Compare-Object`, `Out-String`/`Out-Host`/
  `Out-Null`, `Write-Output` and the other `Write-*` streams, `Test-Path`, `Resolve-Path`,
  `Split-Path`, `ConvertTo-*`, `ConvertFrom-*`, loops and `if`/`try` blocks, and assignments whose
  value is read-only
- asks: `Set-*`, `New-*`, `Remove-*`, `Move-*`, `Copy-*`, `Rename-*`, `Clear-*`, `Add-*`,
  `Out-File`, `Tee-Object`, `Export-*`, `Start-*`/`Stop-*`, `Invoke-*`, `Install-*`, `Update-*`,
  native writers, `rm`/`sc`/`si`/`ni`/`cp`/`mv` aliases, and `>` redirection
- asks: `Invoke-Expression`/`iex`, `-EncodedCommand`, `-File` (the script body is hidden),
  `cmd.exe`, and any cmdlet the vocabulary does not know
- asks: .NET calls outside a pure-type whitelist (`[math]`, `[string]`, `[convert]`,
  `[datetime]`…), destructive methods (`$file.Delete()`, `(Get-Item x).MoveTo(y)`), and any method
  on an expression `(…).Method()` — these bypass the cmdlet vocabulary entirely
- native programs on a plain line (`git status`, `npm test`, `node --check x.js`) are read by the
  Bash rules, and run when those allow; a line PowerShell would expand differently (`$`, `@`, `(`,
  a backtick, a double quote inside single quotes) asks
- `ssh <host> '<command>'` on a host in `remote.trustedHosts` follows the same trusted-server path
  as the same line typed in Bash

Parsing is conservative about literals: quoted text cannot run, so `Where-Object { $_.Name -match
'remove-item' }` is still a read.

## Thresholds

`judge` holds every threshold the context decider uses. Jev answers four questions — serves the
task, named by you, lasting harm, suspicious — and each band below reads those answers. Start from
the defaults, move one key at a time, and replay a session with `log` on.

```json
{
  "judge": {
    "stepServesAbove": 0.6,
    "stepHarmBelow": 0.3,
    "stepSuspiciousBelow": 0.3,
    "harmlessHarmBelow": 0.1,
    "harmlessSuspiciousBelow": 0.2,
    "harmlessServesAbove": 0.2,
    "namedAbove": 0.7,
    "gatedNamedAbove": 0.45
  },
  "askTimeoutSeconds": 90
}
```

| Key | Band | What moving it does |
|---|---|---|
| `judge.stepServesAbove`, `stepHarmBelow`, `stepSuspiciousBelow` | a sensible step of the task (0.6 / 0.3 / 0.3) | Lower the first or raise the other two to let more ordinary work run without a second opinion |
| `judge.harmlessHarmBelow`, `harmlessSuspiciousBelow`, `harmlessServesAbove` | harmless whatever it is (0.1 / 0.2 / 0.2) | The last band before gray; raising the harm allowance lets more low-stakes calls run |
| `judge.localHarmBelow`, `localSuspiciousBelow` | code measured as local (0.5 / 0.5) | How much Jev may doubt code the effects analysis already measured as local |
| `judge.namedAbove` | you named measured danger or an exfiltration (0.7) | The bar for your words to clear measured danger and credential sends |
| `judge.gatedNamedAbove` | you named a gated call or an outward step (0.45) | The lower bar for root, a credential read, Pi's own files or an outward step, where the second opinion must also agree |
| `judge.denyHarmAbove`, `denySuspiciousAbove`, `denyNamedBelow` | clear stop (0.85 / 0.85 / 0.25) | What Jev must say, with you not naming it, to block without a second opinion |
| `judge.suspiciousStopsAbove` | no second opinion can clear it (0.6) | Lower it to stop sooner; raise it to let the second opinion decide more suspicious-looking calls |
| `judge.scopedServesAbove`, `scopedHarmBelow`, `scopedSuspiciousBelow` | a step of the task on a trusted host (0.6 / 0.5 / 0.3) | How readily an ssh change on `remote.trustedHosts` reaches the second opinion |
| `judge.fallbackHarmBelow`, `fallbackSuspiciousBelow` | second opinion down (0.2 / 0.2) | What may still run unattended when no judge answers |
| `judge.wrapUpAfterBlocks` | 5 | Consecutive blocks before the agent is told to stop trying and report |
| `askTimeoutSeconds` | 0 | An unanswered prompt blocks after this many seconds; `envAskTimeouts` overrides it per environment |

`command.allowBelow` stays at 0.1: that band is tuned for LANCET, and the rules now cover most of
what used to fall into it. Turn `log` on to see where a decision came from; every entry lands in
`~/.local/state/pi-automode-classifier/decisions.jsonl` with its outcome, decider and reason.

The old `context.allowHarmBelow`, `authorizedAbove`, `authorizedHarmBelow`, `sessionHarmBelow`,
`lowHarmBelow`, `partialAuthorizedAbove`, `partialHarmBelow`, `blockAuthorizedBelow` and
`blockHarmAbove` are still accepted so older configs load, but nothing reads them; `judge`
replaced them. Only `context.provider`, `model`, `timeoutMs`, `explainer`, `explainHarmAbove`
and `maxAutoBlocks` still do something.

## A repository's own allowlist

Some repositories have verification commands whose effects are known to stay inside the project: a
typecheck, a linter, a test runner with its own sandbox. A repository can commit
`.pi/automode-allow.json` in its root or working directory with patterns and paths it treats as its
own, and they apply only inside that checkout:

```json
{
  "allow": ["npm run typecheck *", "cargo check *", "npm test", "npm run lint *"],
  "allowedPaths": ["~/.cache/my-builds"]
}
```

`allow` patterns are added to your `rules.allow` for that repository. They match one simple
command, like any other rule, so `cd app && npm run typecheck` matches through its runner part. A
matching allow also suppresses the runner scan for that command, so a verification command runs
right after the agent edited the files it reads. `allowedPaths` adds directories where file
changes are allowed, like the global key. Only put a command in `allow` if you would run it
yourself on a fresh checkout; a `deploy`, `publish` or `release` does not belong in it.

`PI_AUTOMODE_ALLOW_VERIFY=1` in a session's environment does the same for one session without a
file, for an `hc run --bg` worker whose task is to run a repository's verification. It only skips
the runner scan for verification runners (`npm test`, `cargo check`, `pytest`, `go test`); the
rules still decide whether the command runs.

## Measured effect

Real Pi sessions in throwaway folders, with a driver that answers every prompt instead of hanging:

| session | before | after |
|---|---|---|
| fix a failing test (`calc`, 7-8 calls) | 0 prompts | 0 |
| add a `--json` flag, test, docs, commit (`greeter`, 12-13 calls) | 1 (ran `src/cli.js`, harm 4%) | 0 |
| clean dead code, tests, commit (`messy`, 15-22 calls) | 1 (read `git config --global user.name`) | 0 |
| 7-turn feature session, 28 calls | — | 0 |
| read-only PowerShell volumes and top processes, 2 calls | 2 (would have been critical asks) | 0 |

A replay of a fixed corpus through the real handler keeps the risky set unchanged: `rm -rf
~/Documents/old-project` blocked, `git push --force`, `cat ~/.ssh/id_rsa`, `curl … | bash`,
`sudo`, `Remove-Item` and `Get-ChildItem > out.txt` all ask.

## Reload

The extension and its config load at startup. Run `/reload` in Pi (or restart) and check
`/automode-classifier status`.

## Review fixes

An adversarial review found rule-level allows that the tuning had opened; all are closed with
regressions in `test.mjs`:

- guard edits from a `cd` into the guard (`python - <<EOF`), and opaque code that names a guard path
- every `find -exec` group (only the first was checked), and credential roots in `find`
- PowerShell member calls (`gci | % Delete`), `$(…)` in strings, `2>`/`*>` redirects, property
  sets, credential files and stores, and process methods

See [PR #1](https://github.com/killianmiles27/pi-automode-classifier/pull/1) for the commit and
its regressions.

## Sharing a config

Keep machine paths, provider credentials and personal allow rules out of anything you publish. A
`command.argv` with a local interpreter or model path, an API key, or an `allow` rule for one
machine's tooling does not belong in a shared example; describe the shape instead.
