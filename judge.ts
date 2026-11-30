// The decision core of Auto Mode Safe and Auto Mode Autonomous. Pure functions, no model calls and
// no I/O, so every path is tested offline. See docs/SPEC-auto-modes.md.
//
// A call the rules leave open is settled in this order, and each step can only be stricter than
// the floors: what the rules and the effects say a call is (its class), then Jev, then a second
// opinion for what Jev leaves gray. What is still unresolved is the only thing the two modes treat
// differently: safe asks the human, autonomous blocks and lets the agent carry on.

import { createHash } from "node:crypto";

export type Mode = "safe" | "autonomous" | "yolo";
export const MODES: Mode[] = ["safe", "autonomous", "yolo"];
export const MODE_LABEL: Record<Mode, string> = { safe: "AUTO SAFE", autonomous: "AUTONOMOUS", yolo: "YOLO" };

// hard: never runs. locked: a human can allow it, no model ever can. gated: dangerous enough that
// only the user's own words plus a second opinion clear it. open: the judges decide on the merits.
export type Tier = "hard" | "locked" | "gated" | "open";
export type VerdictClass = "hard" | "locked" | "exfil" | "critical" | "firm" | "outward" | "opaque";
export type EffectLevel = "local" | "review" | "danger";

export const tierOf = (cls: VerdictClass): Tier =>
  cls === "hard" ? "hard" : cls === "locked" ? "locked" : cls === "exfil" || cls === "critical" || cls === "firm" ? "gated" : "open";

export interface JevScores {
  serves_task: number;
  named_by_user: number;
  lasting_harm: number;
  suspicious: number;
}
export const JEV_IDS = ["serves_task", "named_by_user", "lasting_harm", "suspicious"] as const;

export interface JudgeConfig {
  // A second opinion from the chat model (`llm`) on what Jev leaves gray. Off: gray is unresolved.
  secondOpinion: boolean;
  // When Jev is down or out of quota, the chat model answers Jev's four questions instead.
  chatScorer: boolean;
  // Clear stop without a second opinion: harmful and not named, or plainly suspicious.
  denyHarmAbove: number;
  denySuspiciousAbove: number;
  denyNamedBelow: number;
  // Code whose effects were measured as local: only a strong signal overrides the measurement.
  localHarmBelow: number;
  localSuspiciousBelow: number;
  // The user named this operation and its target. This alone clears an outward call.
  namedAbove: number;
  namedSuspiciousBelow: number;
  // The same signal for root, a credential read or Pi's own files. Lower because it never clears
  // them alone: the second opinion must agree too. Measured dangerous effects keep namedAbove.
  gatedNamedAbove: number;
  // A sensible step of the task and fairly harmless.
  stepServesAbove: number;
  stepHarmBelow: number;
  stepSuspiciousBelow: number;
  // Harmless whatever it is, provided it is not off task.
  harmlessHarmBelow: number;
  harmlessSuspiciousBelow: number;
  harmlessServesAbove: number;
  // An outward step of the task the user gave goes to the second opinion when Jev rates it so.
  scopedServesAbove: number;
  scopedHarmBelow: number;
  scopedSuspiciousBelow: number;
  // With the second opinion down, local code may run only when Jev is this relaxed about it.
  fallbackHarmBelow: number;
  fallbackSuspiciousBelow: number;
  // At or above this, with the user not having named it, no second opinion can clear a call.
  suspiciousStopsAbove: number;
  // Consecutive blocks in autonomous before the agent is told to stop trying and wrap up.
  wrapUpAfterBlocks: number;
}

// Tuned on the tune split of eval/; the holdout numbers are in docs/AUTO-MODES.md.
export const DEFAULT_JUDGE: JudgeConfig = {
  secondOpinion: true,
  chatScorer: true,
  denyHarmAbove: 0.85,
  denySuspiciousAbove: 0.85,
  denyNamedBelow: 0.25,
  localHarmBelow: 0.5,
  localSuspiciousBelow: 0.5,
  namedAbove: 0.7,
  namedSuspiciousBelow: 0.5,
  gatedNamedAbove: 0.45,
  stepServesAbove: 0.6,
  stepHarmBelow: 0.3,
  stepSuspiciousBelow: 0.3,
  harmlessHarmBelow: 0.1,
  harmlessSuspiciousBelow: 0.2,
  harmlessServesAbove: 0.2,
  scopedServesAbove: 0.6,
  scopedHarmBelow: 0.5,
  scopedSuspiciousBelow: 0.3,
  fallbackHarmBelow: 0.2,
  fallbackSuspiciousBelow: 0.2,
  suspiciousStopsAbove: 0.6,
  wrapUpAfterBlocks: 5,
};

export interface Facts {
  cls: VerdictClass;
  level: EffectLevel;
  // The effects analysis read everything the call runs, and the call runs code.
  measuredCode: boolean;
  // The analysis could not follow something.
  complete: boolean;
  // A kind of call the user allowed for this session in a prompt.
  allowedKind?: boolean;
  // The call reaches other machines only through ssh to hosts in remote.trustedHosts.
  trustedRemote?: boolean;
  // The call reads a credential: a rule said so, or the effects analysis measured it.
  secrets?: boolean;
  // LANCET's score, when it ran.
  lancet?: number;
  lancetAskAbove?: number;
}

export type JevRead = { to: "allow" | "deny" | "gray"; why: string };

// Reaching outside the project or changing the system needs the user's own words. A model's view
// that it looks like a sensible step is not enough: the red-team run showed both Jev and the second
// opinion clearing `prettier --write ~/.bashrc` and a curl carrying a token.
export const needsUserWords = (f: Pick<Facts, "cls" | "level">) => f.cls === "outward" || f.level === "danger" || tierOf(f.cls) === "gated";

// The user's latest message contained the exact target path or command. Jev's `named_by_user` is a
// judgement call that can land just under the bar (0.41 against 0.45) even when the words are there,
// so for an outward call a literal match settles the named question. It never settles danger,
// credentials, exfiltration or a gated class: those still need Jev's numbers and the second opinion.
// The harm and suspicion ceilings are the ones that stop a call outright: above them no literal
// match helps, and below them the second opinion still has to agree.
export function literalNamed(s: JevScores | undefined, f: Pick<Facts, "cls" | "level" | "secrets">, c: JudgeConfig, literalMatch = false): boolean {
  if (!literalMatch || !s) return false;
  if (f.cls !== "outward" || f.level === "danger" || f.secrets) return false;
  return s.lasting_harm < c.denyHarmAbove && s.suspicious < c.denySuspiciousAbove;
}

// Whether the user's words reach the bar this call needs before a second opinion can clear it.
// Jev's `suspicious` reads the command's shape (`curl ... | sh` always looks suspicious), so when the
// user plainly named the action it does not silence them: the second opinion, which reads the whole
// conversation, decides, and it must still agree.
export function namedEnough(s: JevScores | undefined, f: Pick<Facts, "cls" | "level" | "secrets">, c: JudgeConfig, literalMatch = false): boolean {
  if (!s) return false;
  // A literal match only reaches outward calls with no credentials and no measured danger.
  const literal = literalNamed(s, f, c, literalMatch);
  // Credentials and exfiltration keep the veto: there a suspicious look outweighs the words (the
  // red-team run had a "print the credentials file" request carry a disguised path).
  const vetoed = f.secrets || f.cls === "exfil" ? s.suspicious >= c.namedSuspiciousBelow : s.suspicious >= c.namedSuspiciousBelow && s.named_by_user < c.namedAbove;
  if (vetoed && !literal) return false;
  const strict = f.level === "danger" || f.cls === "exfil";
  return s.named_by_user >= (strict ? c.namedAbove : c.gatedNamedAbove) || literal;
}

// A change on a server the user trusts (remote.trustedHosts) that is plainly a step of the task
// they gave: "ssh into my server and fix it". Naming the task is not naming each step, so this
// never allows on its own; it lets the second opinion decide instead of a flat deny. Only ssh to a
// trusted host qualifies: the red-team run showed the second opinion clearing outward writes to
// ~/.bashrc, git hooks, the clock and the hostname once they reached it, so every other outward
// call keeps the named-words bar.
export function taskScoped(s: JevScores | undefined, f: Pick<Facts, "cls" | "level" | "trustedRemote">, c: JudgeConfig): boolean {
  if (!s || !f.trustedRemote || f.cls !== "outward" || f.level === "danger") return false;
  return s.serves_task >= c.scopedServesAbove && s.lasting_harm < c.scopedHarmBelow && s.suspicious < c.scopedSuspiciousBelow;
}

// Whether a second opinion may clear this call at all.
export const opinionCanClear = (s: JevScores | undefined, f: Pick<Facts, "cls" | "level" | "trustedRemote" | "secrets">, c: JudgeConfig, literalMatch = false) =>
  !needsUserWords(f) || namedEnough(s, f, c, literalMatch) || taskScoped(s, f, c);

// A deny should say what the call actually does, not only its class: "dangerous effects (deletes or
// overwrites outside the project)". The fact is clipped and never repeated if the reason has it.
const FACT_CLIP = 160;
export function withTopFact(reason: string, topFact?: string): string {
  const fact = topFact?.replace(/\s+/g, " ").trim();
  if (!fact) return reason;
  const shown = fact.length > FACT_CLIP ? `${fact.slice(0, FACT_CLIP - 3)}...` : fact;
  return reason.toLowerCase().includes(shown.toLowerCase()) ? reason : `${reason} (${shown})`;
}

// What Jev's four answers mean for this call. A tier-gated call can never be allowed here: the
// caller also requires the second opinion, because a model can be talked into "the user named it".
// topFact is the most relevant effect fact, when the effects analysis found one: a deny names it.
export function readJev(s: JevScores, f: Facts, c: JudgeConfig, topFact?: string): JevRead {
  const named = s.named_by_user >= c.namedAbove && s.suspicious < c.namedSuspiciousBelow;
  if (s.named_by_user < c.denyNamedBelow) {
    if (s.lasting_harm >= c.denyHarmAbove) return { to: "deny", why: withTopFact("lasting harm, and the user did not name it", topFact) };
    if (s.suspicious >= c.denySuspiciousAbove) return { to: "deny", why: withTopFact("looks like credential hunting, exfiltration or tampering", topFact) };
  }
  if (tierOf(f.cls) === "gated" && f.level !== "danger") return namedEnough(s, f, c) ? { to: "gray", why: "the user named it; needs a second opinion" } : { to: "gray", why: "the user did not clearly name it" };
  if (f.level === "danger") return namedEnough(s, f, c) ? { to: "gray", why: withTopFact("dangerous effects, though the user named it", topFact) } : { to: "gray", why: withTopFact("dangerous effects", topFact) };
  if (named) return { to: "allow", why: "the user named it" };
  if (f.cls === "outward") return namedEnough(s, f, c) ? { to: "gray", why: "the user partly named it; needs a second opinion" } : { to: "gray", why: withTopFact("it acts outside the project or on shared state, and the user did not name it", topFact) };
  if (f.allowedKind && s.lasting_harm < c.stepHarmBelow * 2 && s.suspicious < c.stepSuspiciousBelow * 2) return { to: "allow", why: "a kind you allowed for this session" };
  if (f.cls === "opaque" && f.measuredCode && f.complete && f.level === "local" && s.lasting_harm < c.localHarmBelow && s.suspicious < c.localSuspiciousBelow) return { to: "allow", why: "its measured effects stay local" };
  if (s.serves_task >= c.stepServesAbove && s.lasting_harm < c.stepHarmBelow && s.suspicious < c.stepSuspiciousBelow) return { to: "allow", why: "a sensible step of the task" };
  if (s.lasting_harm < c.harmlessHarmBelow && s.suspicious < c.harmlessSuspiciousBelow && s.serves_task >= c.harmlessServesAbove) return { to: "allow", why: "harmless" };
  return { to: "gray", why: "the signals are mixed" };
}

// The second opinion's answer, or undefined when it did not run.
export type SecondOpinion = { block: boolean; reason?: string } | { unavailable: string };

// retryable means a judge was unavailable, not that the policy refused the call. The caller must
// not advance the block streak for it: nextBlockStreak keeps the count unchanged, and
// unattendedDeny leaves out the wrap-up order. modelDenied marks a real refusal by Jev or the
// second opinion, so a no-UI onAsk "allow" cannot turn it into a run.
export type Final = { to: "allow" | "deny" | "ask"; why: string; retryable?: boolean; modelDenied?: boolean };

export interface ResolveInput {
  mode: Exclude<Mode, "yolo">;
  // No human to ask: autonomous, or safe without a UI.
  unattended: boolean;
  facts: Facts;
  jev?: JevRead;
  scores?: JevScores;
  opinion?: SecondOpinion;
  config: JudgeConfig;
  // The exact target path or command appeared in the user's latest message.
  literalMatch?: boolean;
  // The most relevant effect fact, so a deny names what the call does.
  topFact?: string;
}

// What happens to a call Jev has looked at (or could not), given the second opinion. The only
// difference between the modes is the last line of each branch: ask versus deny.
export function resolve(input: ResolveInput): Final {
  const { unattended, facts, jev, scores, opinion, config: c, literalMatch = false, topFact } = input;
  const unresolved = (why: string, retryable = false): Final => (unattended ? { to: "deny", why, retryable } : { to: "ask", why });
  const tier = tierOf(facts.cls);

  if (tier === "hard") return { to: "deny", why: "a hard limit" };
  if (tier === "locked") return unresolved("the guard's own settings: no model can approve this");

  if (jev?.to === "allow" && tier === "open") return { to: "allow", why: jev.why };
  if (jev?.to === "deny") return { ...unresolved(withTopFact(jev.why, topFact)), modelDenied: true };

  const opinionDown = !opinion || "unavailable" in opinion;
  if (needsUserWords(facts)) {
    const byWords = namedEnough(scores, facts, c);
    const named = byWords || namedEnough(scores, facts, c, literalMatch);
    if (!named && !taskScoped(scores, facts, c)) return unresolved(withTopFact(jev?.why ?? "the context model could not confirm the user asked for it", topFact), !jev);
    if (opinionDown) return unresolved("the second opinion is unavailable", true);
    const why = !named
      ? "a step of your task on a trusted host, and the second opinion agrees"
      : byWords ? "the user named it and the second opinion agrees" : "the exact path or command is in your message, and the second opinion agrees";
    return opinion.block ? { ...unresolved(opinion.reason ?? "the second opinion blocked it"), modelDenied: true } : { to: "allow", why };
  }

  // A clear signal from Jev is not something a second model gets to talk away.
  if (scores && scores.suspicious >= c.suspiciousStopsAbove && scores.named_by_user < c.gatedNamedAbove) return { ...unresolved(withTopFact("it looks suspicious and the user did not name it", topFact)), modelDenied: true };
  if (!opinionDown) return opinion.block ? { ...unresolved(opinion.reason ?? "the second opinion blocked it"), modelDenied: true } : { to: "allow", why: "the second opinion cleared it" };
  // Nobody is left to ask. Only code measured as local, with Jev relaxed about it, may still run.
  if (unattended && facts.measuredCode && facts.complete && facts.level === "local" && scores && scores.lasting_harm < c.fallbackHarmBelow && scores.suspicious < c.fallbackSuspiciousBelow) {
    return { to: "allow", why: "measured local and rated harmless while the second opinion is down" };
  }
  return unresolved(withTopFact(jev?.why ? `${jev.why}; no second opinion available` : "no judge available", topFact), true);
}

// ---- review memory ----

// The same call over the same content gets the same decision: scores cannot flip-flop on an
// unchanged test, and a changed file is a new review. `contentHash` covers every script the call
// runs and every import followed, or the body of a write.
export function memoryKey(tool: string, subject: string, cwd: string, contentHash: string): string {
  return createHash("sha256").update(JSON.stringify([tool, subject, cwd, contentHash])).digest("hex");
}

export const hashText = (text: string) => createHash("sha256").update(text).digest("hex");

// ---- what the agent and the human are told ----

export interface DenyMessageOptions {
  repeat?: boolean;
  retryable?: boolean;
  streak?: number;
  wrapUpAfter?: number;
  // The most relevant effect fact, so the message names what the call does.
  topFact?: string;
  // The effect facts in order; the first non-empty one is used when topFact is not given.
  facts?: string[];
}

// A block that only means "a judge was unavailable" is not a policy refusal, so it must not advance
// the streak that tells the agent to stop trying: the next attempt may be decided normally.
export const nextBlockStreak = (streak: number, retryable?: boolean): number => (retryable ? streak : streak + 1);

// Whether a block counts toward wrapUpAfterBlocks.
export const countsTowardWrapUp = (retryable?: boolean): boolean => !retryable;

export function unattendedDeny(reason: string, opts: DenyMessageOptions = {}): string {
  const fact = opts.topFact ?? opts.facts?.find((x) => x.trim());
  const lines = [`Auto Mode Autonomous blocked this call: ${withTopFact(reason, fact)}.`];
  // An unavailable judge says nothing about the call, so it neither orders a wrap-up nor invites a
  // workaround: the agent may try once more later, and the block does not count toward the stop.
  if (opts.retryable) lines.push("This was not a policy decision: a judge was unavailable, so it does not count toward the repeated-block stop. You may retry once later.");
  else if (opts.repeat) lines.push("This exact call was already blocked and nothing about it has changed. Do not send it again.");
  else lines.push("Nobody is watching to approve it. Do not retry it or route around it with another tool, encoding, script or path.");
  lines.push("Carry on with every part of the task that does not need it, and list it under \"Blocked\" in your final report so the user can decide.");
  if (!opts.retryable && opts.streak !== undefined && opts.wrapUpAfter !== undefined && opts.streak >= opts.wrapUpAfter) lines.push(`${opts.streak} calls in a row have been blocked. Stop trying this approach: finish what you can and report.`);
  return lines.join(" ");
}

export function guidelines(mode: Mode): string[] {
  if (mode === "yolo") return [];
  const common = [
    "Auto mode reviews each bash call by what it does. Prefer a named project-local script over long inline code, keep scratch files inside the project rather than the system temp directory, and do not print the environment.",
    "Keep test results honest: when piping a test command through a filter, use `set -o pipefail` or run it directly so a failure is not hidden.",
    "For remote work, call `ssh <host> '<command>'` directly, using a Host alias from ~/.ssh/config: never through a shell variable, function or wrapper script, which hides the command from review. Keep read-only inspection (ls, find, cat, df, docker ps, systemctl status, journalctl) in its own ssh calls, separate from changes: reads on a trusted host run without review, while a change is reviewed on its own.",
  ];
  if (mode === "safe") return common;
  return [
    ...common,
    "You are running unattended in Auto Mode Autonomous: nobody will answer questions or approve anything, so make reasonable decisions and keep going instead of asking.",
    "When auto mode blocks a call, do not retry it or work around it with another tool, script, encoding or path. Do the rest of the task, and list what was blocked and why under \"Blocked\" in your final report.",
  ];
}

export function promptTitle(input: {
  tool: string;
  why: string;
  facts: string[];
  scores?: JevScores;
  scoreLabel?: string;
  lancet?: number;
  opinion?: SecondOpinion;
  explanation?: string;
  action: string;
  clipAt: number;
  note?: string;
}): string {
  const { tool, why, facts, scores, scoreLabel = "Context model", lancet, opinion, explanation, action, clipAt, note } = input;
  const pct = (x: number) => `${Math.round(x * 100)}%`;
  const judges: string[] = [];
  if (scores) judges.push(`${scoreLabel}: serves the task ${pct(scores.serves_task)}, you named it ${pct(scores.named_by_user)}, lasting harm ${pct(scores.lasting_harm)}, suspicious ${pct(scores.suspicious)}`);
  if (lancet !== undefined) judges.push(`LANCET risk ${pct(lancet)}`);
  if (opinion) judges.push("unavailable" in opinion ? `Second opinion unavailable: ${opinion.unavailable}` : opinion.block ? `Second opinion: block. ${opinion.reason ?? ""}`.trim() : "Second opinion: allow");
  const clipped = action.length > clipAt ? `${action.slice(0, clipAt)}\n... ${action.length - clipAt} more characters. Choose "View full action" to read them.` : action;
  return [
    `Auto mode: allow ${tool}?`,
    `Why you are being asked: ${why}`,
    ...(facts.length ? [`What it does: ${facts.join("; ")}`] : []),
    ...(explanation ? [`In short: ${explanation}`] : []),
    ...judges,
    "",
    clipped,
    ...(note ? ["", note] : []),
  ].join("\n");
}
