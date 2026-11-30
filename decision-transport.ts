import { setTimeout as delay } from "node:timers/promises";
import { JUDGE_QUESTIONS } from "./context.ts";

export interface Registry {
  findOfType(type: "classifier", provider: string, id: string): unknown;
  getProvider?(provider: string): { baseUrl?: string } | undefined;
  getApiKeyForProvider?(provider: string): Promise<string | undefined>;
  classify(
    model: unknown,
    context: { state: Record<string, unknown>; questions: Record<string, object> },
    options?: { signal?: AbortSignal },
  ): Promise<{ answers?: Record<string, unknown>; stopReason?: string; errorMessage?: string; usage?: { input?: number } }>;
}

export interface ContextAnswer {
  answers?: Record<string, number>;
  error?: string;
  ms?: number;
}

type Connection = { provider: string; model: string; timeoutMs: number; endpoint?: string };

export const HARD_QUOTA_RE = /\b402\b|insufficient|funds|credit|balance|quota/i;
const RATE_LIMIT_RE = /\b429\b|rate.?limit|too many requests|overloaded|\b503\b|\b529\b|temporarily unavailable/i;
export const isRateLimitError = (message: string | undefined): boolean => !!message && RATE_LIMIT_RE.test(message) && !HARD_QUOTA_RE.test(message);

export function localDecisionUrl(endpoint: string): string | undefined {
  const port = /^http:\/\/(?:127\.0\.0\.1|\[::1\]):(\d{1,5})\/?$/.exec(endpoint)?.[1];
  if (!port || Number(port) === 0) return undefined;
  try {
    return new URL("/v1/systemone", endpoint).href;
  } catch {
    return undefined;
  }
}

const REGISTRY_QUESTIONS = Object.fromEntries(Object.entries(JUDGE_QUESTIONS).map(([id, q]) => [id, { ...q, type: "bool" }]));

export function readContextScores(raw: Record<string, unknown> | undefined): Record<string, number> | undefined {
  const answers: Record<string, number> = {};
  for (const id of Object.keys(JUDGE_QUESTIONS)) {
    const a = raw?.[id] as { probability?: number; noul?: number } | number | undefined;
    const p = typeof a === "number" ? a : (a?.probability ?? a?.noul);
    if (typeof p !== "number" || !(p >= 0 && p <= 1)) return undefined;
    answers[id] = p;
  }
  return answers;
}

const MAX_RESPONSE_BYTES = 64 * 1024;

async function readSmallJson(response: Response): Promise<{ model?: string; answers?: Record<string, unknown> }> {
  const reader = response.body?.getReader();
  if (!reader) throw new Error("empty response");
  const decoder = new TextDecoder();
  let bytes = 0;
  let text = "";
  try {
    for (;;) {
      const chunk = await reader.read();
      if (chunk.done) break;
      bytes += chunk.value.byteLength;
      if (bytes > MAX_RESPONSE_BYTES) {
        await reader.cancel();
        throw new Error("response exceeds size limit");
      }
      text += decoder.decode(chunk.value, { stream: true });
    }
    return JSON.parse(text + decoder.decode());
  } finally {
    reader.releaseLock();
  }
}

export async function classifyContext(connection: Connection, state: Record<string, unknown>, registry?: Registry, signal?: AbortSignal): Promise<ContextAnswer> {
  const started = performance.now();
  const ms = () => Math.round(performance.now() - started);
  const { endpoint, provider, model, timeoutMs } = connection;
  const label = `${provider}/${model}`;
  const error = (message: string): ContextAnswer => ({ error: message, ms: ms() });
  const checked = (raw: Record<string, unknown> | undefined): ContextAnswer => {
    const answers = readContextScores(raw);
    return answers ? { answers, ms: ms() } : error("invalid response from the context model");
  };

  if (endpoint) {
    const url = localDecisionUrl(endpoint);
    if (!url || provider || !model) return error("invalid local context configuration");
    const timeout = AbortSignal.timeout(timeoutMs);
    try {
      const response = await fetch(url, {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({ model, state, questions: JUDGE_QUESTIONS }),
        redirect: "error",
        signal: signal ? AbortSignal.any([signal, timeout]) : timeout,
      });
      if (!response.ok) {
        await response.body?.cancel();
        return error(`local context server returned HTTP ${response.status}`);
      }
      const body = await readSmallJson(response);
      if (body?.model !== model) return error("local context response does not match context.model");
      return checked(body.answers);
    } catch {
      return error(signal?.aborted ? "context decision cancelled" : timeout.aborted ? `no answer in ${timeoutMs} ms` : "local context server did not return a valid response");
    }
  }

  try {
    const registered = registry?.findOfType("classifier", provider, model);
    if (!registry || !registered) return error(`Pi has no classifier model ${label}`);
    for (let attempt = 0; attempt < 2; attempt++) {
      if (signal?.aborted) return error("context decision cancelled");
      const timeout = AbortSignal.timeout(timeoutMs);
      const result = await registry.classify(registered, { state, questions: REGISTRY_QUESTIONS }, { signal: signal ? AbortSignal.any([signal, timeout]) : timeout });
      if (signal?.aborted) return error("context decision cancelled");
      if (timeout.aborted) return error(`no answer in ${timeoutMs} ms`);
      if (result.stopReason === "stop") return checked(result.answers);
      const message = result.errorMessage?.slice(0, 200) ?? `${label} gave no answer`;
      if (attempt || !isRateLimitError(message)) return error(message);
      await delay(1200, undefined, { signal });
    }
  } catch {
    return error(signal?.aborted ? "context decision cancelled" : `Pi classifier ${label} failed`);
  }
  return error(`${label} gave no answer`);
}
