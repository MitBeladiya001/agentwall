import type { CompiledCondition, CompiledPolicy, CompiledRule } from './load.js';
import type { Action } from './schema.js';

export interface ToolCall {
  server: string;
  tool: string;
  args: unknown;
}

export interface Decision {
  action: Action;
  /** Rule name, or "default". */
  rule: string;
  reason?: string;
}

export type LimitResult = { ok: true } | { ok: false; limit: string; retryAfterMs: number };

/** Decides what happens to each tool call. Rules are checked in order and the first match wins. */
export class PolicyEngine {
  private windows: number[][];
  private readonly now: () => number;

  constructor(readonly policy: CompiledPolicy, opts: { now?: () => number } = {}) {
    this.now = opts.now ?? Date.now;
    this.windows = policy.limits.map(() => []);
  }

  evaluate(call: ToolCall): Decision {
    for (const rule of this.policy.rules) {
      if (rule.server(call.server) && rule.tool(call.tool) && rule.conditions.every((c) => holds(c, call.args, rule.action))) {
        return { action: rule.action, rule: rule.name, reason: rule.reason };
      }
    }
    return { action: this.policy.default, rule: 'default' };
  }

  /** True if the tool is denied whatever its arguments, so it can be left out of tools/list. */
  isHidden(server: string, tool: string): boolean {
    if (!this.policy.hideDeniedTools) return false;
    for (const rule of this.policy.rules) {
      if (!rule.server(server) || !rule.tool(tool)) continue;
      if (!rule.conditions.length) return rule.action === 'deny';
      if (rule.action !== 'deny') return false; // may be allowed for some arguments
    }
    return this.policy.default === 'deny';
  }

  /** Counts the call against every matching rate limit, unless one of them is already full. */
  take(call: Pick<ToolCall, 'server' | 'tool'>): LimitResult {
    const t = this.now();
    const hits: number[][] = [];
    for (const [i, l] of this.policy.limits.entries()) {
      if (!l.server(call.server) || !l.tool(call.tool)) continue;
      const w = this.windows[i]!;
      while (w.length && w[0]! <= t - l.perMs) w.shift();
      if (w.length >= l.max) return { ok: false, limit: l.name, retryAfterMs: Math.max(0, w[0]! + l.perMs - t) };
      hits.push(w);
    }
    for (const w of hits) w.push(t);
    return { ok: true };
  }

  /** Swap in a new policy (hot reload), keeping rate-limit history for limits with the same name. */
  withPolicy(next: CompiledPolicy): PolicyEngine {
    const e = new PolicyEngine(next, { now: this.now });
    const old = new Map(this.policy.limits.map((l, i) => [l.name, this.windows[i]!]));
    e.windows = next.limits.map((l) => old.get(l.name) ?? []);
    return e;
  }
}

function getPath(obj: unknown, path: string[]): unknown {
  let cur = obj;
  for (const k of path) {
    if (typeof cur !== 'object' || cur === null) return undefined;
    cur = (cur as Record<string, unknown>)[k];
  }
  return cur;
}

/** The value a condition looks at. An `a|b` key gathers every one of those arguments that is present into a list. */
function get(obj: unknown, keys: string[][] | null): unknown {
  if (keys === null) return obj;
  if (keys.length === 1) return getPath(obj, keys[0]!);
  const found = keys.map((k) => getPath(obj, k)).filter((v) => v !== undefined);
  return found.length ? found.flat() : undefined;
}

/**
 * List values: an allow rule needs every item to pass; a deny or approve rule fires if any item does.
 * Either way the safer reading wins.
 */
function holds(c: CompiledCondition, args: unknown, action: CompiledRule['action']): boolean {
  const v = get(args, c.keys);
  if (v === undefined) return c.exists === false && !c.itemTests.length && !c.wholeTests.length;
  if (c.exists === false) return false;
  if (!c.wholeTests.every((t) => t(v))) return false;
  if (!c.itemTests.length) return true;
  const items = Array.isArray(v) ? v : [v];
  const ok = (x: unknown) => c.itemTests.every((t) => t(x));
  return action === 'allow' ? items.every(ok) : items.some(ok);
}
