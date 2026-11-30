// Commands are inert strings. These tests never execute destructive operations.
import assert from "node:assert/strict";
import fs from "node:fs";
import path from "node:path";
import os from "node:os";
import { bashVerdict, fileVerdict, makeScope, powershellVerdict, readVerdict } from "./rules.ts";
// Keep the run out of the user's real decisions log; the guard reads this when it loads.
const createdFixtures = [];
function fixtureDir(prefix) {
  const dir = fs.realpathSync.native(fs.mkdtempSync(path.join(os.tmpdir(), prefix)));
  createdFixtures.push(dir);
  return dir;
}
function cleanupFixtures() {
  let tmp;
  try {
    tmp = fs.realpathSync.native(os.tmpdir());
  } catch {
    return;
  }
  for (const dir of createdFixtures.splice(0)) {
    try {
      const rel = path.relative(tmp, dir);
      // Only the mkdtemp directories this test made, never a caller's agent directory.
      if (!rel || rel.startsWith("..") || path.isAbsolute(rel) || !path.basename(dir).startsWith("pi-automode-classifier-")) continue;
      fs.rmSync(dir, { recursive: true, force: true });
    } catch {
      // A fixture that is already gone needs no cleanup.
    }
  }
}
process.once("exit", cleanupFixtures);
process.env.XDG_STATE_HOME = fixtureDir("pi-automode-classifier-state-");
// Outside Pi there is no agent directory; any scratch one exercises the same paths.
if (!process.env.PI_CODING_AGENT_DIR) process.env.PI_CODING_AGENT_DIR = fixtureDir("pi-automode-classifier-agent-");
const { default: extension, loadConfig } = await import("./index.ts");

assert.equal(process.platform, "win32", "Run this regression suite on Windows");
const project = path.join(os.homedir(), "Documents", "pi-windows-test-project");
const scope = () => makeScope(project, [import.meta.dirname]);
let checks = 0;
const check = (actual, expected, label) => { assert.equal(actual, expected, label); checks++; };
for (const target of ["C:/", "/c", "/c/", "/mnt/c", process.env.SystemRoot.replace(/\\/g, "/"), process.env.ProgramFiles.replace(/\\/g, "/")]) {
  check(bashVerdict(`rm -rf '${target}'`, scope()).action, "deny", `protect system path ${target}`);
}
for (const tail of [".aws/credentials", ".ssh/id_ed25519", ".codex/auth.json", ".pi/agent/auth.json"]) {
  const native = path.join(os.homedir(), tail);
  check(readVerdict("read", native, scope())?.action, "ask", `native credential path ${tail}`);
  check(readVerdict("read", native.toUpperCase(), scope())?.action, "ask", `case-insensitive credential path ${tail}`);
  const bashPath = native.replace(/\\/g, "/").replace(/^([a-z]):/i, (_m, d) => `/${d.toLowerCase()}`);
  check(bashVerdict(`cat '${bashPath}'`, scope()).action, "ask", `Git Bash credential path ${tail}`);
}
// A backslash spelling is still the Windows path it names, never a project-relative name.
const nativeCredential = path.join(os.homedir(), ".aws", "credentials");
check(bashVerdict("cat C:\\pi-automode-test\\.aws\\credentials", scope()).action, "ask", "unquoted backslash credential path");
check(bashVerdict(`cat "${nativeCredential}"`, scope()).action, "ask", "double-quoted backslash credential path");
check(bashVerdict(`cat '${nativeCredential}'`, scope()).action, "ask", "single-quoted backslash credential path");
const systemFile = path.join(process.env.SystemRoot, "pi-automode-windows-test.txt");
check(fileVerdict("write", systemFile, scope()).action, "ask", "backslash write outside the working directory");
check(bashVerdict(`cp notes.txt "${systemFile}"`, scope()).action, "ask", "bash cp to a backslash path outside");
check(fileVerdict("write", "D:\\pi-automode-outside\\note.txt", scope()).action, "ask", "drive path outside the working directory");
check(bashVerdict('echo x > "D:\\pi-automode-outside\\note.txt"', scope()).action, "ask", "redirect to a drive path outside");
check(readVerdict("read", "\\\\server\\share\\.aws\\credentials", scope())?.action, "ask", "UNC credential path");
check(readVerdict("grep", path.join(project, ".pi", "agent"), scope())?.action, "ask", "grep tool searches a credential directory");
check(bashVerdict('cp notes.txt \\\\server\\share\\note.txt', scope()).action, "ask", "UNC write outside the working directory");
for (const target of [".pi/settings.json", ".PI/extensions/test.ts", "agents.md", "CLAUDE.MD"]) {
  check(fileVerdict("write", path.join(project, target), scope()).action, "ask", `protect Pi instructions ${target}`);
}
check(bashVerdict("rm -rf .git", scope()).action, "ask", "protect repository metadata");
check(bashVerdict("git status --short", scope()).action, "allow", "routine Git command");
check(powershellVerdict("hc send $env:HC_TERMINAL_ID 'done'", scope()).action, "allow", "PowerShell keeps ordinary Herdr send");
check(powershellVerdict("hc kill t1", scope()).action, "classify", "PowerShell reviews Herdr lifecycle verbs");
check(fileVerdict("write", path.join(project, "src", "app.ts"), scope()).action, "allow", "routine file edit");
for (const command of ["pwsh -Command 'Remove-Item x'", "powershell.exe -EncodedCommand Zg==", "cmd.exe /c del x"]) {
  check(bashVerdict(command, scope()).critical, true, "review a nested Windows shell");
}
const handlers = {};
extension({ on: (event, fn) => handlers[event] = fn, registerCommand: () => {} }, { log: false, decider: [], withoutUi: { onAsk: "allow", rules: { allow: [], deny: [] } } });
const ctx = { cwd: project, hasUI: false, ui: { notify() {} } };
check((await handlers.tool_call({ toolName: "powershell", input: { command: "Remove-Item x" } }, ctx))?.block, true, "headless PowerShell cannot bypass critical review");
check((await handlers.tool_call({ toolName: "read", input: { path: path.join(process.env.PI_CODING_AGENT_DIR, "auth.json") } }, ctx))?.block, true, "protect a custom Pi auth directory");
let statusCommand;
let status;
extension({ on() {}, registerCommand(_name, command) { statusCommand = command; } }, { log: false, decider: ["context"] });
await statusCommand.handler("status", { ...ctx, ui: { notify(message) { status = message; } } });
const loaded = loadConfig().config;
check(status.includes(`context decider ${loaded.context.provider}/${loaded.context.model}`) && !status.includes("model server"), true, "status describes the context provider accurately");
console.log(`${checks} Windows regression checks passed`);
