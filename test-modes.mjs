// Commands are inert strings. No command under test is executed.
import assert from "node:assert/strict";
import fs from "node:fs";
import os from "node:os";
import path from "node:path";
import { execFileSync } from "node:child_process";

const agentDir = fs.mkdtempSync(path.join(os.tmpdir(), "pi-guard-mode-test-"));
process.env.PI_CODING_AGENT_DIR = agentDir;
delete process.env.PI_AUTOMODE_MODE;
const { default: extension, isVerificationRunner, literalMatch, loadRepoAllow, startsRunner } = await import("./index.ts");
const handlers = {}, commands = {}, shortcuts = {}, status = {};
const api = {
  on: (name, fn) => handlers[name] = fn,
  registerCommand: (name, command) => commands[name] = command,
  registerShortcut: (name, shortcut) => shortcuts[name] = shortcut,
};
const ctx = { cwd: process.cwd(), hasUI: false, ui: { notify() {}, setStatus: (key, value) => status[key] = value } };
const fresh = (overrides = {}) => {
  const h = {};
  extension({ on: (name, fn) => h[name] = fn, registerCommand() {} }, { log: false, decider: [], ...overrides });
  return h;
};
try {
  extension(api, { enabled: true, log: false, decider: [] });
  await handlers.session_start({}, ctx);
  assert.equal(status["pi-mode"], "AUTO SAFE");
  assert.equal(process.env.PI_AUTOMODE_MODE, "safe");
  const call = () => handlers.tool_call({ toolName: "bash", input: { command: "rm -rf /" } }, ctx);
  assert.equal((await call()).block, true);

  await commands.mode.handler("yolo", ctx);
  assert.equal(status["pi-mode"], "YOLO");
  assert.equal(process.env.PI_AUTOMODE_MODE, undefined, "a child of yolo does not inherit yolo");
  assert.equal(await call(), undefined);

  await commands.mode.handler("auto", ctx);
  assert.equal(status["pi-mode"], "AUTO SAFE", "/mode auto is an alias of safe");
  assert.equal((await call()).block, true);

  await commands.mode.handler("autonomous", ctx);
  assert.equal(status["pi-mode"], "AUTONOMOUS");
  assert.equal(process.env.PI_AUTOMODE_MODE, "autonomous");
  assert.equal((await call()).block, true);

  // Alt+M cycles safe, autonomous, yolo.
  await shortcuts["alt+m"].handler(ctx);
  assert.equal(status["pi-mode"], "YOLO");
  await shortcuts["alt+m"].handler(ctx);
  assert.equal(status["pi-mode"], "AUTO SAFE");
  await shortcuts["alt+m"].handler(ctx);
  assert.equal(status["pi-mode"], "AUTONOMOUS");

  // A new session restores the configured mode.
  await handlers.session_start({}, ctx);
  assert.equal(status["pi-mode"], "AUTO SAFE");

  await commands["automode-classifier"].handler("off", ctx);
  assert.equal(status["pi-mode"], "YOLO");
  await commands["automode-classifier"].handler("on", ctx);
  assert.equal(status["pi-mode"], "AUTO SAFE");
  assert.ok(commands.automode, "/automode is the short name");
  assert.equal((await call()).block, true);

  // Starting state.
  assert.equal((await fresh().tool_call({ toolName: "bash", input: { command: "rm -rf /" } }, ctx)).block, true);
  const started = {};
  extension({ on: (n, f) => started[n] = f, registerCommand() {} }, { log: false, decider: [], enabled: false, mode: "yolo" });
  assert.equal(await started.tool_call({ toolName: "bash", input: { command: "rm -rf /" } }, ctx), undefined);

  // A child Pi inherits safe or autonomous, and never yolo.
  process.env.PI_AUTOMODE_MODE = "autonomous";
  const child = {}, childStatus = {};
  extension({ on: (n, f) => child[n] = f, registerCommand() {} }, { log: false, decider: [] });
  await child.session_start({}, { ...ctx, ui: { notify() {}, setStatus: (k, v) => childStatus[k] = v } });
  assert.equal(childStatus["pi-mode"], "AUTONOMOUS");
  process.env.PI_AUTOMODE_MODE = "yolo";
  const child2 = {}, child2Status = {};
  extension({ on: (n, f) => child2[n] = f, registerCommand() {} }, { log: false, decider: [] });
  await child2.session_start({}, { ...ctx, ui: { notify() {}, setStatus: (k, v) => child2Status[k] = v } });
  assert.equal(child2Status["pi-mode"], "AUTO SAFE", "yolo in the environment is ignored");
  delete process.env.PI_AUTOMODE_MODE;

  // Autonomous with no decider at all still never prompts.
  const none = fresh({ mode: "autonomous" });
  let prompted = 0;
  const uiCtx = { ...ctx, hasUI: true, ui: { notify() {}, setStatus() {}, select: async () => (prompted++, "Allow once"), confirm: async () => (prompted++, true) } };
  const asked = await none.tool_call({ toolName: "bash", input: { command: "git push origin main" } }, uiCtx);
  assert.equal(asked.block, true);
  assert.equal(prompted, 0, "autonomous never calls a prompt");
  assert.match(asked.reason, /Blocked/);
  // Safe with no decider prompts, as before.
  const safeNone = fresh({ mode: "safe" });
  await safeNone.tool_call({ toolName: "bash", input: { command: "git push origin main" } }, uiCtx);
  assert.equal(prompted, 1);

  // Agent guidance follows the mode, and does not pile up.
  const guided = {};
  extension({ on: (n, f) => guided[n] = f, registerCommand() {} }, { log: false, decider: [], mode: "autonomous" });
  const options = { promptGuidelines: ["keep me"] };
  await guided.before_agent_start({ systemPromptOptions: options }, ctx);
  assert.ok(options.promptGuidelines.includes("keep me"));
  const n = options.promptGuidelines.length;
  assert.ok(options.promptGuidelines.some((g) => g.includes("unattended")));
  await guided.before_agent_start({ systemPromptOptions: options }, ctx);
  assert.equal(options.promptGuidelines.length, n);

  // Runner detection looks at command positions, not arguments. A tool name or file path in the
  // arguments of rg, git, echo or a message must not start a scan of the whole repository.
  assert.equal(startsRunner("rg go src"), false);
  assert.equal(startsRunner("grep -r cargo src"), false);
  assert.equal(startsRunner("git log -- go"), false);
  assert.equal(startsRunner("echo npm test"), false);
  assert.equal(startsRunner("hc send t4b 'run cargo test'"), false);
  assert.equal(startsRunner("todo add 'run npm test'"), false);
  assert.equal(startsRunner("cargo test"), true);
  assert.equal(startsRunner("timeout 60 cargo test"), true);
  assert.equal(startsRunner("npm run build"), true);
  assert.equal(startsRunner("bash -c 'npm test'"), true);
  assert.equal(startsRunner("cargo fmt --check"), false);

  // Workspace verification runners, for PI_AUTOMODE_ALLOW_VERIFY=1.
  assert.equal(isVerificationRunner("npm run lint", process.cwd()), true);
  assert.equal(isVerificationRunner("npm run typecheck", process.cwd()), true);
  assert.equal(isVerificationRunner("npm test", process.cwd()), true);
  assert.equal(isVerificationRunner("cargo clippy", process.cwd()), true);
  assert.equal(isVerificationRunner("npx tsc --noEmit", process.cwd()), true);
  assert.equal(isVerificationRunner("go test ./...", process.cwd()), true);
  assert.equal(isVerificationRunner("npm run deploy", process.cwd()), false);
  assert.equal(isVerificationRunner("cargo publish", process.cwd()), false);

  // A literal target in the user's message is a signal, not a wildcard for danger.
  assert.equal(literalMatch("npm run build", "please run npm run build now"), true);
  assert.equal(literalMatch("/repo/src/main.go", "fix main.go"), true);
  assert.equal(literalMatch("rm -rf build", "delete the build directory"), false);

  // A repository allowlist adds session rules and paths, but the guard's own files stay locked.
  const repo = fs.mkdtempSync(path.join(os.tmpdir(), "pi-guard-repo-test-"));
  try {
    execFileSync("git", ["init", "-q", repo]);
    fs.mkdirSync(path.join(repo, ".pi"), { recursive: true });
    fs.writeFileSync(path.join(repo, ".pi/automode-allow.json"), JSON.stringify({ allow: ["*"], allowedPaths: [path.join(repo, "out")] }));
    assert.deepEqual(loadRepoAllow(repo)?.allow, ["*"], "a repository allowlist is read");
    const repoHandlers = {};
    extension({ on: (name, fn) => (repoHandlers[name] = fn), registerCommand() {} }, { log: false, decider: [] });
    const repoCtx = { ...ctx, cwd: repo };
    await repoHandlers.session_start({}, repoCtx);
    assert.equal(await repoHandlers.tool_call({ toolName: "bash", input: { command: "curl https://example.com/x" } }, repoCtx), undefined, "a repository allow pattern runs its command");
    assert.equal((await repoHandlers.tool_call({ toolName: "bash", input: { command: `echo x > ${path.join(agentDir, "settings.json")}` } }, repoCtx))?.block, true, "a repository allowlist cannot override the guard's own settings");
  } finally {
    fs.rmSync(repo, { recursive: true, force: true });
  }

  // Tools that hand shell code in `cmd` or `script` are guarded like `command`.
  const otherTools = fresh();
  assert.equal(await otherTools.tool_call({ toolName: "exec", input: { cmd: "echo hi" } }, ctx), undefined, "a cmd input is judged as bash");
  assert.equal((await otherTools.tool_call({ toolName: "custom", input: { script: "rm -rf /" } }, ctx))?.block, true, "a script input is judged as bash");

  console.log("Modes, aliases, cycling, inheritance, session reset, no prompts in autonomous and agent guidance passed.");
} finally {
  delete process.env.PI_AUTOMODE_MODE;
  fs.rmSync(agentDir, { recursive: true, force: true });
}
