import { randomUUID } from 'node:crypto';
import { performance } from 'node:perf_hooks';
import { classify, type RpcId } from './jsonrpc.js';
import type { AuditStore, Decision as LoggedDecision, Direction } from './audit/store.js';
import type { PolicyEngine } from './policy/engine.js';
import { DEFAULT_TOOL_GUARD_CONFIG, ToolGuard, type ToolGuardConfig } from './tools/guard.js';
import { DEFAULT_OUTPUT_GUARD_CONFIG, OutputGuard, type OutputGuardConfig } from './output/guard.js';

export interface SessionOptions {
  /** Name of the upstream server, used in policies and the audit log. */
  serverName: string;
  sessionId?: string;
  audit?: AuditStore;
  /** Current policy. A getter, so a reloaded policy applies to the next call. */
  policy?: () => PolicyEngine | undefined;
  toClient: (line: string) => void;
  toServer: (line: string) => void;
  log?: (msg: string) => void;
  /** Called when a call waits for approval (e.g. a desktop notification). */
  notify?: (title: string, body: string) => void;
  /** How often to check the approval queue for a decision. Default 250 ms. */
  approvalPollMs?: number;
  /** Overrides for tool-definition pinning and poisoning scanning (e.g. --no-pin, --no-scan). */
  tools?: Partial<ToolGuardConfig>;
  /** Overrides for output scanning and redaction (e.g. --no-output-scan, --no-redact, --redact-pii). */
  outputGuard?: Partial<OutputGuardConfig>;
}

type Outcome = 'approved' | 'denied' | 'expired' | 'cancelled' | 'unavailable';

const now = () => performance.timeOrigin + performance.now();
const ELICIT_PREFIX = 'agentwall-ask-';

/**
 * One agent ↔ server connection. Transport-agnostic: it receives lines from either side,
 * applies the policy to tools/call, asks for approval when needed, and logs everything.
 */
export class Session {
  readonly sessionId: string;
  private readonly log: (m: string) => void;
  /** `${direction}:${rpcId}` → audit row id, method, and tool name of an open request */
  private open = new Map<string, { callId?: number; method: string; tool?: string }>();
  /** tools/call requests waiting for approval, by client request id */
  private held = new Map<string, () => void>();
  /** our elicitation requests to the client, by id */
  private asks = new Map<string, (r: { result?: any; error?: unknown }) => void>();
  private askSeq = 0;
  private clientCanElicit = false;
  private initialized = false;
  private closed = false;
  private readonly guard: ToolGuard;
  private readonly outputGuard: OutputGuard;

  constructor(private readonly o: SessionOptions) {
    this.sessionId = o.sessionId ?? randomUUID();
    this.log = o.log ?? ((m) => process.stderr.write(`[agentwall] ${m}\n`));
    this.guard = new ToolGuard({ audit: o.audit, sessionId: this.sessionId, log: this.log, notify: o.notify });
    this.outputGuard = new OutputGuard({ audit: o.audit, sessionId: this.sessionId, log: this.log, notify: o.notify });
  }

  /** A line from the agent. The promise settles once the line has been forwarded or answered. */
  async fromClient(line: string): Promise<void> {
    const msg = parse(line);
    const c = classify(msg);
    if (!msg) {
      this.log('client sent a line that is not JSON; forwarded as is');
      return this.o.toServer(line);
    }

    if (c.kind === 'response' && typeof c.id === 'string' && c.id.startsWith(ELICIT_PREFIX)) {
      this.asks.get(c.id)?.({ result: msg.result, error: msg.error });
      return; // our own question, not for the server
    }
    if (c.kind === 'notification' && c.method === 'notifications/cancelled') {
      const cancel = this.held.get(String(msg.params?.requestId));
      if (cancel) {
        cancel(); // the server never saw this request, so it needs no cancel either
        this.audit((a) => a.recordNotification({ ...this.base('client_to_server'), method: c.method, params: msg.params, at: now() }));
        return;
      }
    }
    if (c.kind === 'request' && c.method === 'initialize') {
      this.clientCanElicit = msg.params?.capabilities?.elicitation !== undefined;
    }

    const callId = this.record('client_to_server', c, msg);
    if (c.kind === 'request' && c.method === 'tools/call') return this.gate(c.id, callId, msg, line);
    this.o.toServer(line);
  }

  /** A line from the upstream server. */
  fromServer(line: string): void {
    const msg = parse(line);
    if (!msg) {
      this.log('server sent a line that is not JSON; forwarded as is');
      return this.o.toClient(line);
    }
    const c = classify(msg);
    let blockedOutput = false;
    if (c.kind === 'response') {
      const req = this.open.get(`client_to_server:${c.id}`);
      if (req?.method === 'initialize') this.initialized = true;
      if (req?.method === 'tools/list') line = this.filterTools(msg) ?? line;
      if (req?.method === 'tools/call') {
        const out = this.outputGuard.inspectResponse(msg, {
          server: this.o.serverName,
          tool: req.tool,
          callId: req.callId,
          config: this.outputConfig(this.o.policy?.()),
        });
        if (out.modified) line = JSON.stringify(msg);
        if (out.blocked) {
          blockedOutput = true;
          if (req.callId !== undefined) {
            const callId = req.callId;
            this.audit((a) => a.recordDecision(callId, {
              decision: 'output_injection',
              rule: 'output_injection',
              reason: `score ${out.injection?.score.toFixed(2) ?? ''}`,
            }));
          }
        }
      }
    }
    this.record('server_to_client', c, msg, blockedOutput);
    this.o.toClient(line);
  }

  /** The policy was reloaded: tell the client its tool list may have changed. */
  policyChanged(): void {
    if (this.initialized && !this.closed) this.o.toClient(JSON.stringify({ jsonrpc: '2.0', method: 'notifications/tools/list_changed' }));
  }

  /** The agent went away: stop waiting for approvals. */
  close(): void {
    this.closed = true;
    for (const cancel of [...this.held.values()]) cancel();
  }

  private async gate(id: RpcId, callId: number | undefined, msg: any, line: string): Promise<void> {
    const tool = msg.params?.name;
    if (typeof tool !== 'string') return this.o.toServer(line);
    const engine = this.o.policy?.();
    const args = msg.params?.arguments ?? {};
    const call = { server: this.o.serverName, tool, args };

    const d = engine?.evaluate(call);
    const decided = (decision: LoggedDecision) =>
      callId !== undefined && d && this.audit((a) => a.recordDecision(callId, { decision, rule: d.rule, reason: d.reason }));
    const why = (text: string) => `${text} (policy rule: ${d!.rule})`;

    if (d?.action === 'deny') {
      decided('deny');
      return this.block(id, callId, why(d.reason ?? `the tool "${tool}" is not allowed`));
    }
    const guardBlock = this.guard.checkCall(this.o.serverName, tool, this.toolConfig(engine));
    if (guardBlock) {
      callId !== undefined && this.audit((a) => a.recordDecision(callId, {
        decision: guardBlock.decision, rule: guardBlock.decision, reason: guardBlock.reason,
      }));
      return this.block(id, callId, guardBlock.reason);
    }
    if (!engine || !d) return this.o.toServer(line);
    const limit = engine.take(call);
    if (!limit.ok) {
      callId !== undefined && this.audit((a) => a.recordDecision(callId, { decision: 'rate_limited', rule: limit.limit }));
      return this.block(id, callId, `rate limit "${limit.limit}" reached; try again in ${Math.ceil(limit.retryAfterMs / 1000)}s.`);
    }
    if (d.action === 'approve') {
      const timeoutMs = engine.policy.approval.timeoutMs;
      const outcome = await this.approve(id, callId, tool, args, d.rule, d.reason, timeoutMs);
      if (outcome === 'cancelled') return;
      if (outcome !== 'approved') {
        decided(outcome === 'expired' ? 'expired' : 'rejected');
        return this.block(id, callId, why({
          denied: 'a person denied it',
          expired: `nobody approved it within ${formatMs(timeoutMs)}`,
          unavailable: 'approval is required, but there is no way to ask: the client does not support MCP elicitation and the audit log (which `agentwall approve` uses) is off',
        }[outcome]));
      }
      decided('approved');
    } else {
      decided('allow');
    }
    this.o.toServer(line);
  }

  /** Ask in the client UI (MCP elicitation) and in the approval queue at once; the first answer wins. */
  private approve(id: RpcId, callId: number | undefined, tool: string, args: unknown, rule: string, reason: string | undefined, timeoutMs: number): Promise<Outcome> {
    const audit = this.o.audit;
    if (this.closed || (!audit && !this.clientCanElicit)) return Promise.resolve(this.closed ? 'cancelled' : 'unavailable');

    return new Promise<Outcome>((resolve) => {
      const createdAt = Date.now();
      let approvalId: number | undefined;
      let askId: string | undefined;
      let timer: NodeJS.Timeout | undefined;
      let poll: NodeJS.Timeout | undefined;
      let settled = false;

      const finish = (outcome: Exclude<Outcome, 'unavailable'>, by: string) => {
        if (settled) return;
        // The queue is the source of truth: if someone else decided first, their answer stands.
        if (approvalId !== undefined && audit && !this.safe(() => audit.decideApproval(approvalId!, outcome, by), true)) {
          const row = this.safe(() => audit.getApproval(approvalId!), undefined);
          if (row && row.status !== 'pending') outcome = row.status;
        }
        settled = true;
        clearTimeout(timer);
        clearInterval(poll);
        this.held.delete(String(id));
        if (askId) {
          this.asks.delete(askId);
          if (by !== 'elicitation') {
            this.o.toClient(JSON.stringify({ jsonrpc: '2.0', method: 'notifications/cancelled', params: { requestId: askId, reason: `${outcome} elsewhere` } }));
          }
        }
        resolve(outcome);
      };

      this.held.set(String(id), () => finish('cancelled', 'client'));
      timer = setTimeout(() => finish('expired', 'timeout'), timeoutMs);

      if (audit) {
        approvalId = this.safe(() => audit.createApproval({
          callId, sessionId: this.sessionId, server: this.o.serverName, tool, args, rule, reason, createdAt, expiresAt: createdAt + timeoutMs,
        }), undefined);
        if (approvalId !== undefined) {
          poll = setInterval(() => {
            const row = this.safe(() => audit.getApproval(approvalId!), undefined);
            if (row && row.status !== 'pending') finish(row.status, row.decided_by ?? 'queue');
          }, this.o.approvalPollMs ?? 250);
          const hint = `approval #${approvalId} needed: ${this.o.serverName} → ${tool}. Run: agentwall approve ${approvalId}  (or: agentwall deny ${approvalId})`;
          this.log(hint);
          this.o.notify?.('AgentWall: approval needed', hint);
        }
      }

      if (this.clientCanElicit) {
        askId = `${ELICIT_PREFIX}${++this.askSeq}`;
        const shown = JSON.stringify(args, null, 2);
        this.asks.set(askId, ({ result, error }) => {
          if (error) {
            this.asks.delete(askId!);
            askId = undefined;
            this.log('client could not show the approval question; waiting for `agentwall approve` instead');
            if (approvalId === undefined) finish('denied', 'elicitation');
            return;
          }
          finish(result?.action === 'accept' && result?.content?.approve === true ? 'approved' : 'denied', 'elicitation');
        });
        this.o.toClient(JSON.stringify({
          jsonrpc: '2.0', id: askId, method: 'elicitation/create',
          params: {
            message: `AgentWall: the agent wants to run "${tool}" on ${this.o.serverName}.\n\n` +
              `Arguments:\n${shown.length > 1500 ? shown.slice(0, 1500) + '\n…' : shown}\n\n` +
              `Policy rule: ${rule}${reason ? ` (${reason})` : ''}`,
            requestedSchema: {
              type: 'object',
              properties: { approve: { type: 'boolean', title: 'Allow this call', description: 'Tick to let it run', default: false } },
              required: ['approve'],
            },
          },
        }));
      }

      if (approvalId === undefined && !askId) finish('denied', 'agentwall');
    });
  }

  private block(id: RpcId, callId: number | undefined, text: string): void {
    const result = { content: [{ type: 'text', text: `AgentWall blocked this call: ${text}` }], isError: true };
    this.o.toClient(JSON.stringify({ jsonrpc: '2.0', id, result }));
    if (callId !== undefined) this.audit((a) => a.recordResponse(callId, { result, isError: true, blocked: true, endedAt: now() }));
    this.open.delete(`client_to_server:${id}`);
  }

  /** Returns a rewritten line if tools were removed, otherwise undefined. */
  private filterTools(msg: any): string | undefined {
    const tools = msg.result?.tools;
    if (!Array.isArray(tools)) return undefined;
    const engine = this.o.policy?.();
    const guard = this.guard.inspectList(this.o.serverName, tools, this.toolConfig(engine));
    const kept = tools.filter((t: any) => {
      if (typeof t?.name !== 'string') return true;
      if (guard.blocked.has(t.name)) return false;
      return !engine?.isHidden(this.o.serverName, t.name);
    });
    if (kept.length === tools.length) return undefined;
    msg.result.tools = kept;
    return JSON.stringify(msg);
  }

  private toolConfig(engine: PolicyEngine | undefined): ToolGuardConfig {
    return { ...DEFAULT_TOOL_GUARD_CONFIG, ...engine?.policy.tools, ...this.o.tools };
  }

  private outputConfig(engine: PolicyEngine | undefined): OutputGuardConfig {
    return { ...DEFAULT_OUTPUT_GUARD_CONFIG, ...engine?.policy.output, ...this.o.outputGuard };
  }

  private record(direction: Direction, c: ReturnType<typeof classify>, msg: any, blocked = false): number | undefined {
    if (c.kind === 'request') {
      const callId = this.audit((a) => a.recordRequest({ ...this.base(direction), rpcId: c.id, method: c.method, params: msg.params, startedAt: now() }));
      const tool = c.method === 'tools/call' && typeof msg.params?.name === 'string' ? msg.params.name : undefined;
      this.open.set(`${direction}:${c.id}`, { callId, method: c.method, tool });
      return callId;
    }
    if (c.kind === 'notification') {
      this.audit((a) => a.recordNotification({ ...this.base(direction), method: c.method, params: msg.params, at: now() }));
    } else if (c.kind === 'response') {
      const key = `${direction === 'client_to_server' ? 'server_to_client' : 'client_to_server'}:${c.id}`;
      const req = this.open.get(key);
      if (!req) return undefined;
      this.open.delete(key);
      // A tool failure arrives as a successful JSON-RPC result with `isError: true`.
      const isError = c.isError || msg.result?.isError === true;
      if (req.callId !== undefined) {
        const callId = req.callId;
        this.audit((a) => a.recordResponse(callId, { result: msg.result, error: msg.error, isError, blocked, endedAt: now() }));
      }
    }
    return undefined;
  }

  private base(direction: Direction) {
    return { sessionId: this.sessionId, server: this.o.serverName, direction };
  }

  /** Auditing must never break the agent's session. */
  private audit<T>(f: (a: AuditStore) => T): T | undefined {
    return this.o.audit ? this.safe(() => f(this.o.audit!), undefined) : undefined;
  }

  private safe<T, F>(f: () => T, fallback: F): T | F {
    try {
      return f();
    } catch (e) {
      this.log(`audit failed: ${(e as Error).message}`);
      return fallback;
    }
  }
}

function parse(line: string): any {
  try {
    const v = JSON.parse(line);
    return typeof v === 'object' && v !== null ? v : undefined;
  } catch {
    return undefined;
  }
}

const formatMs = (ms: number) => (ms >= 60_000 && ms % 60_000 === 0 ? `${ms / 60_000}m` : `${ms / 1000}s`);
