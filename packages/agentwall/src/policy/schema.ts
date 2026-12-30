import { z } from 'zod';

const UNITS: Record<string, number> = { ms: 1, s: 1000, m: 60_000, h: 3_600_000 };

/** "500ms" | "30s" | "2m" | "1h", or a number of seconds. */
export function parseDuration(v: string | number): number {
  if (typeof v === 'number') {
    if (!(v > 0)) throw new Error(`duration must be positive, got ${v}`);
    return v * 1000;
  }
  const m = /^(\d+(?:\.\d+)?)\s*(ms|s|m|h)$/.exec(v.trim());
  if (!m) throw new Error(`invalid duration "${v}" (use e.g. 500ms, 30s, 2m, 1h)`);
  return Number(m[1]) * UNITS[m[2]!]!;
}

// Checked with refinements, not transforms: zod skips transforms once any other field has failed,
// and the policy author should see every problem at once.
function issueIfThrows(ctx: z.RefinementCtx, f: () => unknown): void {
  try {
    f();
  } catch (e) {
    ctx.addIssue({ code: 'custom', message: (e as Error).message });
  }
}
const duration = z.union([z.number(), z.string()]).superRefine((v, ctx) => issueIfThrows(ctx, () => parseDuration(v)));

/** JavaScript regex, plus a leading (?i) / (?s) / (?m) flag group as in Go, Python and RE2. */
export function compileRegex(src: string): RegExp {
  const m = /^\(\?([ims]+)\)/.exec(src);
  return m ? new RegExp(src.slice(m[0].length), m[1]) : new RegExp(src);
}
const regex = z.string().superRefine((v, ctx) => issueIfThrows(ctx, () => compileRegex(v)));

const oneOrMany = z.union([z.string().min(1), z.array(z.string().min(1)).min(1)])
  .transform((v) => (Array.isArray(v) ? v : [v]));

export const ConditionSchema = z.strictObject({
  glob: oneOrMany.optional(),
  not_glob: oneOrMany.optional(),
  within: oneOrMany.optional(),
  not_within: oneOrMany.optional(),
  regex: regex.optional(),
  not_regex: regex.optional(),
  equals: z.unknown().optional(),
  in: z.array(z.unknown()).optional(),
  max_length: z.number().int().nonnegative().optional(),
  exists: z.boolean().optional(),
  schema: z.record(z.string(), z.unknown()).optional(),
});
export type Condition = z.infer<typeof ConditionSchema>;

export const Action = z.enum(['allow', 'deny', 'approve']);
export type Action = z.infer<typeof Action>;

export const RuleSchema = z.strictObject({
  name: z.string().optional(),
  server: oneOrMany.default(['*']),
  tool: oneOrMany,
  action: Action,
  reason: z.string().optional(),
  when: z.record(z.string(), ConditionSchema).optional(),
});

export const LimitSchema = z.strictObject({
  name: z.string().optional(),
  server: oneOrMany.default(['*']),
  tool: oneOrMany.default(['*']),
  max: z.number().int().positive(),
  per: duration,
});

export const ToolGuardSchema = z.strictObject({
  pin: z.boolean().default(true),
  on_change: z.enum(['allow', 'warn', 'block']).default('block'),
  scan: z.boolean().default(true),
  on_poison: z.enum(['allow', 'warn', 'block']).default('block'),
  block_severity: z.enum(['low', 'medium', 'high']).default('high'),
});

export const OutputGuardSchema = z.strictObject({
  scan: z.boolean().default(true),
  on_injection: z.enum(['allow', 'warn', 'tag', 'block']).default('warn'),
  threshold: z.number().min(0).max(1).default(0.7),
  redact_secrets: z.boolean().default(true),
  redact_pii: z.boolean().default(false),
});

export const PolicySchema = z.strictObject({
  version: z.literal(1),
  default: z.enum(['allow', 'deny']).default('allow'),
  hide_denied_tools: z.boolean().default(true),
  approval: z.strictObject({
    timeout: duration.default('2m'),
  }).default({ timeout: '2m' }),
  tools: ToolGuardSchema.default({
    pin: true,
    on_change: 'block',
    scan: true,
    on_poison: 'block',
    block_severity: 'high',
  }),
  output: OutputGuardSchema.default({
    scan: true,
    on_injection: 'warn',
    threshold: 0.7,
    redact_secrets: true,
    redact_pii: false,
  }),
  rules: z.array(RuleSchema).default([]),
  limits: z.array(LimitSchema).default([]),
});
export type PolicyFile = z.infer<typeof PolicySchema>;
