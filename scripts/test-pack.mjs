// Packed-install smoke test: `npm pack`, unpack the tarball into a consumer directory
// outside the repository, then load the packed extension the way Pi would and check
// that it exports a default function plus `hooks`, and that invoking it registers the
// `/veto` command and the `tool_call` handler. No network and no Pi install needed.
//
// Run with `npm run test:pack`. Uses `tar -xzf`, which works on Linux and on the
// bsdtar shipped with modern Windows.
import assert from "node:assert/strict";
import { execFileSync } from "node:child_process";
import fs from "node:fs";
import os from "node:os";
import path from "node:path";
import { fileURLToPath } from "node:url";

const root = path.resolve(path.dirname(fileURLToPath(import.meta.url)), "..");
const sep = path.sep;

// `npm` is a shell script or a .cmd shim depending on the platform, and Node refuses to
// spawn .cmd files without a shell. The npm CLI is plain JavaScript, so run it with the
// same Node binary when it sits next to it.
function npm(args, options) {
  const cli = path.join(path.dirname(process.execPath), "node_modules", "npm", "bin", "npm-cli.js");
  if (fs.existsSync(cli)) return execFileSync(process.execPath, [cli, ...args], options);
  return execFileSync("npm", args, { ...options, shell: process.platform === "win32" });
}

const packDir = fs.mkdtempSync(path.join(os.tmpdir(), "pi-veto-pack-"));
const consumerRoot = fs.mkdtempSync(path.join(os.tmpdir(), "pi-veto-consumer-"));
const consumerDir = path.join(consumerRoot, "consumer");

try {
  assert.ok(!consumerDir.startsWith(root + sep), `consumer directory ${consumerDir} must be outside ${root}`);
  fs.mkdirSync(consumerDir, { recursive: true });

  const packed = npm(["pack", "--json", "--pack-destination", packDir], {
    cwd: root,
    encoding: "utf8",
    stdio: ["ignore", "pipe", "inherit"],
  });
  // npm may print notices before the JSON document.
  const report = JSON.parse(packed.slice(packed.indexOf("[")));
  const filename = report[0]?.filename;
  assert.ok(filename, "npm pack did not report a tarball name");
  const tarball = path.join(packDir, filename);
  assert.ok(fs.existsSync(tarball), `npm pack did not create ${tarball}`);

  // Run tar from the pack directory with relative paths. GNU tar, which Git Bash puts first
  // on PATH on Windows, reads a drive letter in an archive or -C path as a remote host.
  const archive = path.relative(packDir, tarball).split(path.sep).join("/");
  const destination = path.relative(packDir, consumerDir).split(path.sep).join("/");
  execFileSync("tar", ["-xzf", archive, "-C", destination], {
    cwd: packDir,
    stdio: ["ignore", "inherit", "inherit"],
  });

  const packageDir = path.join(consumerDir, "package");
  const packedManifest = JSON.parse(fs.readFileSync(path.join(packageDir, "package.json"), "utf8"));
  assert.equal(packedManifest.name, "pi-veto", "the packed manifest carries the package name");
  assert.deepEqual(packedManifest.pi?.extensions, ["./index.ts"], "the packed manifest declares the extension entry");
  for (const entry of packedManifest.pi.extensions) {
    assert.ok(fs.existsSync(path.join(packageDir, entry)), `the packed tarball contains ${entry}`);
  }

  // Load the packed entry in a child whose working directory is the consumer, so the entry
  // is the plain relative specifier `./package/index.ts`. Passing a computed path to
  // `import()` is what write-time analysis rightly flags, and a literal is enough here.
  // A child also keeps the import out of this process, so it cannot pick up repo modules.
  // The default export is invoked the way Pi would, with a minimal stub API, so a packed
  // install that fails to register its command or tool handler is caught here.
  const probe = `const m = await import("./package/index.ts");
if (typeof m.default !== "function") throw new Error("the packed extension has no default function");
if (typeof m.hooks !== "object" || m.hooks === null) throw new Error("the packed extension has no hooks record");
const commands = {};
const handlers = {};
const shortcuts = {};
const pi = {
  on: (name, handler) => { handlers[name] = handler; },
  registerCommand: (name, command) => { commands[name] = command; },
  registerShortcut: (name, shortcut) => { shortcuts[name] = shortcut; },
};
m.default(pi, { log: false, decider: [] });
if (typeof commands.veto?.handler !== "function") throw new Error("the packed extension does not register /veto");
if (typeof handlers.tool_call !== "function") throw new Error("the packed extension does not register a tool_call handler");
if (typeof handlers.session_start !== "function") throw new Error("the packed extension does not register a session_start handler");
console.log("test:pack import ok");`;
  execFileSync(process.execPath, ["--input-type=module", "--eval", probe], {
    cwd: consumerDir,
    env: {
      ...process.env,
      PI_CODING_AGENT_DIR: path.join(consumerDir, "agent"),
      XDG_STATE_HOME: path.join(consumerDir, "state"),
    },
    stdio: "inherit",
  });

  console.log(`test:pack ok (${filename}, ${report[0].files?.length ?? "?"} files)`);
} finally {
  fs.rmSync(consumerRoot, { recursive: true, force: true });
  fs.rmSync(packDir, { recursive: true, force: true });
}
