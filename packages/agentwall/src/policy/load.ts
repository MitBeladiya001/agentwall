import { readFileSync } from 'node:fs';
import { dirname, resolve } from 'node:path';
import { parseDocument } from 'yaml';
import picomatch from 'picomatch';
import { Ajv } from 'ajv';
import { isDeepStrictEqual } from 'node:util';
import { PolicySchema, compileRegex, parseDuration, type Action, type Condition } from './schema.js';
import { isInside, pathCandidates, resolveRoot } from './paths.js';
import type { ToolGuardConfig } from '../tools/guard.js';
import type { OutputGuardConfig } from '../output/guard.js';

export class PolicyError extends Error {
  constructor(readonly issues: string[], readonly file?: string) {
    super(`invalid policy${file ? ` ${file}` : ''}:\n  - ${issues.join('\n  - ')}`);
    this.name = 'PolicyError';
  }
}

type Test = (v: unknown) => boolean;
type NameTest = (name: string) => boolean;
export interface CompiledCondition {
  /** Dotted paths to read (several for an `a|b` key); null = the whole arguments object ($args). */
  keys: string[][] | null;
  exists?: boolean;
  /** Applied to each item when the value is a list. */
  itemTests: Test[];
  /** Applied to the value as a whole. */
  wholeTests: Test[];
}
export interface CompiledRule {
  name: string;
  action: Action;
  reason?: string;
  server: NameTest;
  tool: NameTest;
  conditions: CompiledCondition[];
}
export interface CompiledLimit {
  name: string;
  server: NameTest;
  tool: NameTest;
  max: number;
  perMs: number;
}
export interface CompiledPolicy {
  default: 'allow' | 'deny';
  hideDeniedTools: boolean;
  approval: { timeoutMs: number };
  tools: ToolGuardConfig;
  output: OutputGuardConfig;
  rules: CompiledRule[];
  limits: CompiledLimit[];
  /** Hints such as "this glob looks like a path; use within". */
  warnings: string[];
}

export interface ParseOptions {
  /** Relative `within` roots resolve against this (the policy file's folder). */
  baseDir: string;
  /** Relative path arguments resolve against this (the upstream server's working folder). Default process.cwd(). */
  cwd?: string;
  file?: string;
}

export function loadPolicyFile(path: string, cwd?: string): CompiledPolicy {
  const file = resolve(path);
  let text: string;
  try {
    text = readFileSync(file, 'utf8');
  } catch (e) {
    throw new PolicyError([(e as Error).message], file);
  }
  return parsePolicy(text, { baseDir: dirname(file), cwd, file });
}

export function parsePolicy(text: string, opts: ParseOptions): CompiledPolicy {
  const doc = parseDocument(text, { prettyErrors: true });
  if (doc.errors.length) throw new PolicyError(doc.errors.map((e) => e.message.split('\n')[0]!), opts.file);

  const parsed = PolicySchema.safeParse(doc.toJS() ?? {});
  if (!parsed.success) {
    throw new PolicyError(parsed.error.issues.map((i) => `${i.path.join('.') || '(top level)'}: ${i.message}`), opts.file);
  }
  const p = parsed.data;
  const issues: string[] = [];
  const warnings: string[] = [];
  const ajv = new Ajv({ allErrors: true, strict: false });
  const cwd = opts.cwd ?? process.cwd();

  const rules = p.rules.map((r, i): CompiledRule => ({
    name: r.name ?? `rule #${i + 1}`,
    action: r.action,
    reason: r.reason,
    server: picomatch(r.server, { dot: true }),
    tool: picomatch(r.tool, { dot: true }),
    conditions: Object.entries(r.when ?? {}).map(([key, c]) =>
      compileCondition(key, c, `rules.${i}.when.${key}`, { ajv, baseDir: opts.baseDir, cwd, issues, warnings })),
  }));
  if (issues.length) throw new PolicyError(issues, opts.file);

  return {
    default: p.default,
    hideDeniedTools: p.hide_denied_tools,
    approval: { timeoutMs: parseDuration(p.approval.timeout) },
    tools: {
      pin: p.tools.pin,
      onChange: p.tools.on_change,
      scan: p.tools.scan,
      onPoison: p.tools.on_poison,
      blockSeverity: p.tools.block_severity,
    },
    output: {
      scan: p.output.scan,
      onInjection: p.output.on_injection,
      threshold: p.output.threshold,
      redactSecrets: p.output.redact_secrets,
      redactPii: p.output.redact_pii,
    },
    rules,
    limits: p.limits.map((l, i) => ({
      name: l.name ?? `limit #${i + 1}`,
      server: picomatch(l.server, { dot: true }),
      tool: picomatch(l.tool, { dot: true }),
      max: l.max,
      perMs: parseDuration(l.per),
    })),
    warnings,
  };
}

interface Ctx { ajv: Ajv; baseDir: string; cwd: string; issues: string[]; warnings: string[] }

function compileCondition(key: string, c: Condition, at: string, ctx: Ctx): CompiledCondition {
  const item: Test[] = [];
  const whole: Test[] = [];
  const str = (f: (s: string) => boolean): Test => (v) => typeof v === 'string' && f(v);

  if (c.glob || c.not_glob) {
    for (const g of [...(c.glob ?? []), ...(c.not_glob ?? [])]) {
      if (/^(\/|\.{1,2}\/|~)/.test(g)) ctx.warnings.push(`${at}: "${g}" looks like a path; "within" also stops ../ and symlink escapes`);
    }
  }
  if (c.glob) { const m = picomatch(c.glob, { dot: true }); item.push(str((s) => m(s))); }
  if (c.not_glob) { const m = picomatch(c.not_glob, { dot: true }); item.push(str((s) => !m(s))); }
  if (c.within || c.not_within) {
    const inside = (roots: string[]) => {
      const rs = roots.map((r) => resolveRoot(r, ctx.baseDir));
      return (s: string) => pathCandidates(s, ctx.cwd).map((p) => rs.some((r) => isInside(r, p)));
    };
    if (c.within) { const f = inside(c.within); item.push(str((s) => f(s).every(Boolean))); }
    if (c.not_within) { const f = inside(c.not_within); item.push(str((s) => f(s).every((x) => !x))); }
  }
  for (const [op, negate] of [['regex', false], ['not_regex', true]] as const) {
    const src = c[op];
    if (src === undefined) continue;
    try {
      const re = compileRegex(src);
      item.push(str((s) => re.test(s) !== negate));
    } catch (e) {
      ctx.issues.push(`${at}.${op}: ${(e as Error).message}`);
    }
  }
  if ('equals' in c && c.equals !== undefined) { const want = c.equals; item.push((v) => isDeepStrictEqual(v, want)); }
  if (c.in) { const set = c.in; item.push((v) => set.some((w) => isDeepStrictEqual(v, w))); }
  if (c.max_length !== undefined) { const n = c.max_length; item.push(str((s) => s.length <= n)); }
  if (c.schema) {
    try {
      const validate = ctx.ajv.compile(c.schema);
      whole.push((v) => validate(v) as boolean);
    } catch (e) {
      ctx.issues.push(`${at}.schema: ${(e as Error).message}`);
    }
  }
  return { keys: key === '$args' ? null : key.split('|').map((k) => k.trim().split('.')), exists: c.exists, itemTests: item, wholeTests: whole };
}
