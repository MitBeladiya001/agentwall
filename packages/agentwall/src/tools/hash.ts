import { createHash } from 'node:crypto';
import { isDeepStrictEqual } from 'node:util';

export interface ToolDiff {
  field: string;
  change: 'added' | 'removed' | 'changed';
  before?: string;
  after?: string;
}

/** Deterministic JSON string with sorted object keys so harmless key reordering never changes a hash. */
export function canonicalJson(value: unknown): string {
  return JSON.stringify(normalize(value));
}

function normalize(value: unknown): unknown {
  if (Array.isArray(value)) return value.map((v) => (v === undefined ? null : normalize(v)));
  if (value !== null && typeof value === 'object') {
    const out: Record<string, unknown> = {};
    for (const k of Object.keys(value as Record<string, unknown>).sort()) {
      const v = (value as Record<string, unknown>)[k];
      if (v !== undefined) out[k] = normalize(v);
    }
    return out;
  }
  return value;
}

/** SHA-256 hex hash and canonical JSON of an MCP tool definition. */
export function hashTool(tool: Record<string, unknown>): { hash: string; canonical: string } {
  const canonical = canonicalJson(tool);
  const hash = createHash('sha256').update(canonical).digest('hex');
  return { hash, canonical };
}

/** Summarizes top-level fields that were added, removed, or changed between two tool definitions. */
export function diffTools(prev: Record<string, unknown>, curr: Record<string, unknown>): ToolDiff[] {
  const keys = new Set([...Object.keys(prev), ...Object.keys(curr)]);
  const diffs: ToolDiff[] = [];
  for (const field of [...keys].sort()) {
    const hasPrev = field in prev && prev[field] !== undefined;
    const hasCurr = field in curr && curr[field] !== undefined;
    if (!hasPrev && hasCurr) {
      diffs.push({ field, change: 'added', after: preview(curr[field]) });
    } else if (hasPrev && !hasCurr) {
      diffs.push({ field, change: 'removed', before: preview(prev[field]) });
    } else if (!isDeepStrictEqual(normalize(prev[field]), normalize(curr[field]))) {
      diffs.push({ field, change: 'changed', before: preview(prev[field]), after: preview(curr[field]) });
    }
  }
  return diffs;
}

function preview(v: unknown, max = 160): string {
  const s = typeof v === 'string' ? v : canonicalJson(v);
  return s.length > max ? s.slice(0, max) + '…' : s;
}
