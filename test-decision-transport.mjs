import assert from "node:assert/strict";
import { once } from "node:events";
import http from "node:http";
import { classifyContext, localDecisionUrl } from "./decision-transport.ts";
import { JUDGE_QUESTIONS } from "./context.ts";
import extension, { DEFAULTS, hooks } from "./index.ts";

const hosted = { provider: "openrouter", model: "typesafe/jev-1.14", timeoutMs: 1000 };
const state = { task: "Review the documentation" };
const rows = Object.fromEntries(Object.keys(JUDGE_QUESTIONS).map((id) => [id, 0.25]));
const mock = {
  findOfType: (...args) => (assert.deepEqual(args, ["classifier", "openrouter", "typesafe/jev-1.14"]), {}),
  classify: async (_model, request) => {
    assert.deepEqual(request.state, state);
    assert.ok(Object.values(request.questions).every((question) => question.type === "bool"));
    return { stopReason: "stop", answers: rows };
  },
};
assert.deepEqual((await classifyContext(hosted, state, mock)).answers, rows);
assert.match((await classifyContext(hosted, state, { ...mock, classify: async () => { throw new Error("test provider failed"); } })).error, /failed/);
assert.equal(localDecisionUrl("http://[::1]:1080/"), "http://[::1]:1080/v1/systemone");
for (const invalid of ["http://localhost:1", "http://127.0.0.1:0", "http://127.0.0.1:99999", "http://127.0.0.1:80/?x=1", "http://127.0.0.1:80@localhost:3"]) {
  assert.equal(localDecisionUrl(invalid), undefined);
}

let mode = "valid";
let otherRequests = 0;
let posted;
const server = http.createServer(async (req, res) => {
  if (req.url !== "/v1/systemone") {
    otherRequests++;
    res.end();
    return;
  }
  const chunks = [];
  for await (const chunk of req) chunks.push(chunk);
  posted = JSON.parse(Buffer.concat(chunks));
  if (mode === "redirect") {
    res.writeHead(307, { Location: "/other" }).end();
    return;
  }
  if (mode === "stall") return;
  const answers = Object.fromEntries(Object.entries(rows).map(([id, noul]) => [id, { type: "noul", noul }]));
  if (mode === "bad score") answers.suspicious.noul = 1.5;
  if (mode === "missing score") delete answers.suspicious;
  res.end(JSON.stringify({ model: mode === "wrong model" ? "other-model" : "pinned-model", answers, ...(mode === "large" ? { padding: "a".repeat(65_536) } : {}) }));
});
server.listen(0, "127.0.0.1");
await once(server, "listening");
const local = { endpoint: `http://127.0.0.1:${server.address().port}`, provider: "", model: "pinned-model", timeoutMs: 1000 };
try {
  assert.deepEqual((await classifyContext(local, state, mock)).answers, rows);
  assert.deepEqual(posted, { model: local.model, state, questions: JUDGE_QUESTIONS });
  for (const bad of ["wrong model", "bad score", "missing score", "redirect", "large"]) {
    mode = bad;
    assert.equal(typeof (await classifyContext(local, state)).error, "string", bad);
  }
  assert.equal(otherRequests, 0);
  mode = "bad score";
  const handlers = {};
  let fallbackCalls = 0;
  hooks.context = async () => { fallbackCalls++; return { answers: rows }; };
  extension({ on: (event, handler) => { handlers[event] = handler; }, registerCommand() {} }, {
    decider: ["context"], mode: "autonomous", log: false, context: { ...DEFAULTS.context, ...local },
  });
  const ctx = { cwd: process.cwd(), hasUI: false, modelRegistry: {
    find: () => { fallbackCalls++; return undefined; },
    streamSimple: () => { fallbackCalls++; throw new Error("unexpected chat call"); },
  } };
  try {
    assert.equal((await handlers.tool_call({ toolName: "bash", input: { command: "terraform plan" } }, ctx))?.block, true);
    assert.equal(fallbackCalls, 0);
  } finally {
    delete hooks.context;
  }
  mode = "stall";
  assert.match((await classifyContext({ ...local, timeoutMs: 30 }, state)).error, /no answer in 30 ms/);
  assert.match((await classifyContext(local, state, undefined, AbortSignal.abort())).error, /cancelled/);
} finally {
  server.closeAllConnections();
  await new Promise((resolve) => server.close(resolve));
}
console.log("Decision transport checks passed for Pi registry and local System One.");
