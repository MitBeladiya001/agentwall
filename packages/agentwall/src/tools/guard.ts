import type { AuditStore, ToolPinRow } from '../audit/store.js';
import { diffTools, hashTool } from './hash.js';
import { maxSeverity, meetsSeverity, scanTool, type Severity, type ToolFinding } from './scan.js';

export type GuardAction = 'allow' | 'warn' | 'block';

export interface ToolGuardConfig {
  pin: boolean;
  onChange: GuardAction;
  scan: boolean;
  onPoison: GuardAction;
  blockSeverity: Severity;
}

export const DEFAULT_TOOL_GUARD_CONFIG: ToolGuardConfig = {
  pin: true,
  onChange: 'block',
  scan: true,
  onPoison: 'block',
  blockSeverity: 'high',
};

export interface ToolGuardOptions {
  audit?: AuditStore;
  sessionId?: string;
  log?: (msg: string) => void;
  notify?: (title: string, body: string) => void;
  now?: () => number;
}

export interface InspectResult {
  /** tool name → block reason (removed from tools/list and rejected on tools/call) */
  blocked: Map<string, string>;
  /** tool name → poisoning findings */
  findings: Map<string, ToolFinding[]>;
  /** tool names whose definition changed from their pin */
  rugPulls: Set<string>;
}

export interface CallGuardBlock {
  decision: 'rug_pull' | 'poisoned';
  reason: string;
}

/**
 * Protects against tool-poisoning attacks and rug-pull definition updates:
 * pins canonical SHA-256 hashes (TOFU) and scans tool metadata for hidden instructions.
 */
export class ToolGuard {
  private readonly log: (m: string) => void;
  private readonly now: () => number;
  /** Fallback pin store when the audit database is disabled (--no-audit). */
  private readonly memPins = new Map<string, ToolPinRow>();
  /** Last poisoning findings observed for each `${server}:${tool}` in this session. */
  private readonly lastFindings = new Map<string, ToolFinding[]>();
  /** Fingerprint of the last logged scan event per tool so repeated tools/list calls don't spam. */
  private readonly lastScanSig = new Map<string, string>();

  constructor(private readonly o: ToolGuardOptions = {}) {
    this.log = o.log ?? ((m) => process.stderr.write(`[agentwall] ${m}\n`));
    this.now = o.now ?? Date.now;
  }

  inspectList(server: string, tools: unknown[], cfg: ToolGuardConfig): InspectResult {
    const blocked = new Map<string, string>();
    const findings = new Map<string, ToolFinding[]>();
    const rugPulls = new Set<string>();
    const t = this.now();

    for (const raw of tools) {
      if (typeof raw !== 'object' || raw === null) continue;
      const tool = raw as Record<string, unknown>;
      const name = tool.name;
      if (typeof name !== 'string' || !name) continue;
      const key = `${server}:${name}`;
      const { hash, canonical } = hashTool(tool);

      // 1. Rug-pull pinning (TOFU)
      if (cfg.pin) {
        const prev = this.getPin(server, name);
        if (!prev) {
          this.saveNewPin(server, name, hash, canonical, t);
          this.recordEvent({ server, tool: name, kind: 'new', hash, action: 'allow', at: t });
        } else if (prev.hash === hash) {
          if (prev.status === 'changed') {
            this.restorePin(server, name, t);
            this.recordEvent({ server, tool: name, kind: 'restored', hash, prevHash: prev.pending_hash ?? undefined, action: 'allow', at: t });
            this.log(`tool "${name}" on ${server} reverted to its pinned definition (${short(hash)})`);
          } else {
            this.touchPin(server, name, hash, canonical, t);
          }
        } else {
          // Hash mismatch: keep the original trusted pin intact until a human approves.
          rugPulls.add(name);
          const isNewChange = prev.status !== 'changed' || prev.pending_hash !== hash;
          if (isNewChange) {
            this.markChanged(server, name, hash, canonical, t);
            const diffs = safeDiff(prev.definition, tool);
            const changedFields = diffs.map((d) => `${d.field} (${d.change})`).join(', ') || 'definition';
            if (cfg.onChange !== 'allow') {
              const action = cfg.onChange === 'block' ? 'block' : 'warn';
              this.recordEvent({
                server, tool: name, kind: 'rug_pull', severity: 'high',
                hash, prevHash: prev.hash, findings: diffs, action, at: t,
              });
              const msg = `tool "${name}" on ${server} changed since pinned (${short(prev.hash)} → ${short(hash)}; ${changedFields}). ` +
                `Inspect with: agentwall tools diff ${server} ${name}  (or trust with: agentwall tools approve ${server} ${name})`;
              this.log(`warning: ${msg}`);
              this.o.notify?.('AgentWall: tool definition changed', msg);
            }
          }
          if (cfg.onChange === 'block') {
            blocked.set(name, rugPullReason(server, name, prev.hash, hash));
          }
        }
      }

      // 2. Tool-poisoning scan
      if (cfg.scan && cfg.onPoison !== 'allow') {
        const found = scanTool(tool);
        if (found.length) {
          this.lastFindings.set(key, found);
          findings.set(name, found);
          const top = maxSeverity(found)!;
          const shouldBlock = cfg.onPoison === 'block' && meetsSeverity(top, cfg.blockSeverity);
          const action = shouldBlock ? 'block' : 'warn';
          const sig = `${hash}:${action}:${top}:${found.map((f) => f.rule).join(',')}`;
          if (this.lastScanSig.get(key) !== sig) {
            this.lastScanSig.set(key, sig);
            this.recordEvent({
              server, tool: name, kind: 'poisoned', severity: top,
              hash, findings: found, action, at: t,
            });
            const summary = summarizeFindings(found);
            const verb = shouldBlock ? 'blocked' : 'warning';
            this.log(`${verb}: tool "${name}" on ${server} flagged for possible poisoning (${top}: ${summary})`);
            if (shouldBlock) {
              this.o.notify?.('AgentWall: poisoned tool blocked', `${server} → ${name}: ${summary}`);
            }
          }
          if (shouldBlock && !blocked.has(name)) {
            blocked.set(name, poisonReason(name, top, found));
          }
        } else {
          this.lastFindings.delete(key);
          this.lastScanSig.delete(key);
        }
      }
    }

    return { blocked, findings, rugPulls };
  }

  /** Checks whether a tools/call should be blocked due to a pinned-hash mismatch or poisoning finding. */
  checkCall(server: string, tool: string, cfg: ToolGuardConfig): CallGuardBlock | undefined {
    if (cfg.pin && cfg.onChange === 'block') {
      const pin = this.getPin(server, tool);
      if (pin?.status === 'changed') {
        return {
          decision: 'rug_pull',
          reason: rugPullReason(server, tool, pin.hash, pin.pending_hash ?? 'unknown'),
        };
      }
    }
    if (cfg.scan && cfg.onPoison === 'block') {
      const found = this.lastFindings.get(`${server}:${tool}`);
      if (found?.length) {
        const top = maxSeverity(found)!;
        if (meetsSeverity(top, cfg.blockSeverity)) {
          return { decision: 'poisoned', reason: poisonReason(tool, top, found) };
        }
      }
    }
    return undefined;
  }

  private getPin(server: string, tool: string): ToolPinRow | undefined {
    if (this.o.audit) return this.safe(() => this.o.audit!.getToolPin(server, tool), undefined);
    return this.memPins.get(`${server}:${tool}`);
  }

  private saveNewPin(server: string, tool: string, hash: string, definition: string, at: number): void {
    if (this.o.audit) return this.safe(() => this.o.audit!.upsertToolPin({ server, tool, hash, definition, at }), undefined);
    this.memPins.set(`${server}:${tool}`, {
      server, tool, hash, definition, status: 'pinned', first_seen: at, last_seen: at,
      changed_at: null, pending_hash: null, pending_definition: null,
    });
  }

  private touchPin(server: string, tool: string, hash: string, definition: string, at: number): void {
    if (this.o.audit) return this.safe(() => this.o.audit!.upsertToolPin({ server, tool, hash, definition, at }), undefined);
    const p = this.memPins.get(`${server}:${tool}`);
    if (p) p.last_seen = at;
  }

  private markChanged(server: string, tool: string, pendingHash: string, pendingDefinition: string, at: number): void {
    if (this.o.audit) return this.safe(() => this.o.audit!.markToolChanged({ server, tool, pendingHash, pendingDefinition, at }), undefined);
    const p = this.memPins.get(`${server}:${tool}`);
    if (p) {
      p.status = 'changed';
      p.pending_hash = pendingHash;
      p.pending_definition = pendingDefinition;
      p.changed_at = at;
      p.last_seen = at;
    }
  }

  private restorePin(server: string, tool: string, at: number): void {
    if (this.o.audit) return this.safe(() => this.o.audit!.restoreToolPin(server, tool, at), undefined);
    const p = this.memPins.get(`${server}:${tool}`);
    if (p) {
      p.status = 'pinned';
      p.pending_hash = null;
      p.pending_definition = null;
      p.changed_at = null;
      p.last_seen = at;
    }
  }

  private recordEvent(e: Parameters<AuditStore['recordToolEvent']>[0]): void {
    if (!this.o.audit) return;
    this.safe(() => this.o.audit!.recordToolEvent({ ...e, sessionId: this.o.sessionId }), undefined);
  }

  private safe<T, F>(f: () => T, fallback: F): T | F {
    try {
      return f();
    } catch (e) {
      this.log(`tool guard failed: ${(e as Error).message}`);
      return fallback;
    }
  }
}

function safeDiff(prevJson: string, curr: Record<string, unknown>) {
  try {
    return diffTools(JSON.parse(prevJson) as Record<string, unknown>, curr);
  } catch {
    return [];
  }
}

const short = (h: string) => h.slice(0, 12);

function summarizeFindings(findings: ToolFinding[]): string {
  const rules = [...new Set(findings.map((f) => f.rule))];
  return rules.join(', ');
}

function rugPullReason(server: string, tool: string, oldHash: string, newHash: string): string {
  return `tool "${tool}" definition changed since it was pinned (${short(oldHash)} → ${short(newHash)}); ` +
    `inspect with \`agentwall tools diff ${server} ${tool}\` or trust with \`agentwall tools approve ${server} ${tool}\``;
}

function poisonReason(tool: string, severity: Severity, findings: ToolFinding[]): string {
  return `tool "${tool}" was flagged for possible tool poisoning (${severity}: ${summarizeFindings(findings)})`;
}
