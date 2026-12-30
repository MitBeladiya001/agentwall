import Database from 'better-sqlite3';
import type { RpcId } from '../jsonrpc.js';

export type Direction = 'client_to_server' | 'server_to_client';

export interface CallRow {
  id: number;
  session_id: string;
  server: string;
  direction: Direction;
  kind: 'request' | 'notification';
  rpc_id: string | null;
  method: string;
  tool: string | null;
  params: string | null;
  result: string | null;
  error: string | null;
  status: 'pending' | 'ok' | 'error' | 'blocked';
  started_at: number;
  ended_at: number | null;
  latency_ms: number | null;
  truncated: number;
  /** What the policy decided for a tools/call. */
  decision: Decision | null;
  rule: string | null;
  reason: string | null;
}

export type Decision = 'allow' | 'deny' | 'approved' | 'rejected' | 'expired' | 'rate_limited' | 'rug_pull' | 'poisoned' | 'output_injection';
export type ApprovalStatus = 'pending' | 'approved' | 'denied' | 'expired' | 'cancelled';
export type ToolPinStatus = 'pinned' | 'changed';
export type ToolEventKind = 'new' | 'rug_pull' | 'poisoned' | 'approved' | 'restored' | 'reset';
export type ToolEventAction = 'allow' | 'warn' | 'block' | 'approve';
export type OutputEventKind = 'injection' | 'redaction';
export type OutputEventAction = 'warn' | 'redact' | 'tag' | 'block';

export interface OutputEventRow {
  id: number;
  call_id: number | null;
  session_id: string | null;
  server: string;
  tool: string | null;
  kind: OutputEventKind;
  severity: string | null;
  score: number | null;
  findings: string | null;
  action: OutputEventAction;
  created_at: number;
}

export interface ToolPinRow {
  server: string;
  tool: string;
  hash: string;
  definition: string;
  status: ToolPinStatus;
  first_seen: number;
  last_seen: number;
  changed_at: number | null;
  pending_hash: string | null;
  pending_definition: string | null;
}

export interface ToolEventRow {
  id: number;
  session_id: string | null;
  server: string;
  tool: string;
  kind: ToolEventKind;
  severity: string | null;
  hash: string | null;
  prev_hash: string | null;
  findings: string | null;
  action: ToolEventAction;
  created_at: number;
}

export interface ApprovalRow {
  id: number;
  call_id: number | null;
  session_id: string;
  server: string;
  tool: string;
  args: string | null;
  rule: string | null;
  reason: string | null;
  status: ApprovalStatus;
  created_at: number;
  expires_at: number;
  decided_at: number | null;
  decided_by: string | null;
}

export interface AuditOptions {
  /** Payloads (params, result, error) larger than this are cut. Default 64 KiB. */
  maxPayloadBytes?: number;
}

/** Each entry upgrades the database by one version (PRAGMA user_version). Never edit a released entry. */
const MIGRATIONS: string[] = [
  // 1: phase 1, calls table
  `
CREATE TABLE IF NOT EXISTS calls (
  id          INTEGER PRIMARY KEY AUTOINCREMENT,
  session_id  TEXT    NOT NULL,
  server      TEXT    NOT NULL,
  direction   TEXT    NOT NULL,
  kind        TEXT    NOT NULL,
  rpc_id      TEXT,
  method      TEXT    NOT NULL,
  tool        TEXT,
  params      TEXT,
  result      TEXT,
  error       TEXT,
  status      TEXT    NOT NULL,
  started_at  REAL    NOT NULL,
  ended_at    REAL,
  latency_ms  REAL,
  truncated   INTEGER NOT NULL DEFAULT 0
);
CREATE INDEX IF NOT EXISTS calls_session ON calls(session_id, started_at);
CREATE INDEX IF NOT EXISTS calls_server  ON calls(server, started_at);
`,
  // 2: phase 2, policy decisions and the approval queue
  `
ALTER TABLE calls ADD COLUMN decision TEXT;
ALTER TABLE calls ADD COLUMN rule TEXT;
ALTER TABLE calls ADD COLUMN reason TEXT;
CREATE TABLE approvals (
  id          INTEGER PRIMARY KEY AUTOINCREMENT,
  call_id     INTEGER,
  session_id  TEXT NOT NULL,
  server      TEXT NOT NULL,
  tool        TEXT NOT NULL,
  args        TEXT,
  rule        TEXT,
  reason      TEXT,
  status      TEXT NOT NULL,
  created_at  REAL NOT NULL,
  expires_at  REAL NOT NULL,
  decided_at  REAL,
  decided_by  TEXT
);
CREATE INDEX approvals_status ON approvals(status, created_at);
`,
  // 3: phase 3, tool definition pins and poisoning scan events
  `
CREATE TABLE tool_pins (
  server             TEXT NOT NULL,
  tool               TEXT NOT NULL,
  hash               TEXT NOT NULL,
  definition         TEXT NOT NULL,
  status             TEXT NOT NULL DEFAULT 'pinned',
  first_seen         REAL NOT NULL,
  last_seen          REAL NOT NULL,
  changed_at         REAL,
  pending_hash       TEXT,
  pending_definition TEXT,
  PRIMARY KEY (server, tool)
);
CREATE TABLE tool_events (
  id         INTEGER PRIMARY KEY AUTOINCREMENT,
  session_id TEXT,
  server     TEXT NOT NULL,
  tool       TEXT NOT NULL,
  kind       TEXT NOT NULL,
  severity   TEXT,
  hash       TEXT,
  prev_hash  TEXT,
  findings   TEXT,
  action     TEXT NOT NULL,
  created_at REAL NOT NULL
);
CREATE INDEX tool_events_server ON tool_events(server, tool, created_at);
`,
  // 4: phase 4, output scanning and redaction events
  `
CREATE TABLE output_events (
  id         INTEGER PRIMARY KEY AUTOINCREMENT,
  call_id    INTEGER,
  session_id TEXT,
  server     TEXT NOT NULL,
  tool       TEXT,
  kind       TEXT NOT NULL,
  severity   TEXT,
  score      REAL,
  findings   TEXT,
  action     TEXT NOT NULL,
  created_at REAL NOT NULL
);
CREATE INDEX output_events_server ON output_events(server, created_at);
`,
];

/** Append-only audit log of every MCP message that passes through the proxy. */
export class AuditStore {
  private db: Database.Database;
  private readonly max: number;
  private insert: Database.Statement;
  private complete: Database.Statement;

  constructor(path: string, opts: AuditOptions = {}) {
    this.max = opts.maxPayloadBytes ?? 64 * 1024;
    this.db = new Database(path);
    this.db.pragma('journal_mode = WAL');
    this.db.pragma('synchronous = NORMAL');
    // Proxies, the CLI and the dashboard share one file, so wait for locks instead of failing.
    this.db.pragma('busy_timeout = 5000');
    this.migrate();
    this.insert = this.db.prepare(`
      INSERT INTO calls (session_id, server, direction, kind, rpc_id, method, tool, params, status, started_at, ended_at, truncated)
      VALUES (@session_id, @server, @direction, @kind, @rpc_id, @method, @tool, @params, @status, @started_at, @ended_at, @truncated)`);
    this.complete = this.db.prepare(`
      UPDATE calls SET result = @result, error = @error, status = @status, ended_at = @ended_at,
             latency_ms = @ended_at - started_at, truncated = truncated | @truncated
      WHERE id = @id`);
  }

  recordRequest(r: {
    sessionId: string; server: string; direction: Direction; rpcId: RpcId;
    method: string; params: unknown; startedAt: number;
  }): number {
    const p = this.serialize(r.params);
    const info = this.insert.run({
      session_id: r.sessionId, server: r.server, direction: r.direction, kind: 'request',
      rpc_id: String(r.rpcId), method: r.method, tool: toolName(r.method, r.params),
      params: p.text, status: 'pending', started_at: r.startedAt, ended_at: null, truncated: p.truncated,
    });
    return Number(info.lastInsertRowid);
  }

  recordResponse(callId: number, r: { result?: unknown; error?: unknown; isError: boolean; blocked?: boolean; endedAt: number }): void {
    const res = this.serialize(r.result);
    const err = this.serialize(r.error);
    this.complete.run({
      id: callId, result: res.text, error: err.text, status: r.blocked ? 'blocked' : r.isError ? 'error' : 'ok',
      ended_at: r.endedAt, truncated: res.truncated | err.truncated,
    });
  }

  recordNotification(n: { sessionId: string; server: string; direction: Direction; method: string; params: unknown; at: number }): void {
    const p = this.serialize(n.params);
    this.insert.run({
      session_id: n.sessionId, server: n.server, direction: n.direction, kind: 'notification',
      rpc_id: null, method: n.method, tool: null, params: p.text, status: 'ok',
      started_at: n.at, ended_at: n.at, truncated: p.truncated,
    });
  }

  listCalls(q: { limit: number; sessionId?: string; server?: string }): CallRow[] {
    const where: string[] = [];
    if (q.sessionId) where.push('session_id = @sessionId');
    if (q.server) where.push('server = @server');
    const sql = `SELECT * FROM calls ${where.length ? 'WHERE ' + where.join(' AND ') : ''}
                 ORDER BY started_at DESC, id DESC LIMIT @limit`;
    return this.db.prepare(sql).all({ ...q }) as CallRow[];
  }

  recordDecision(callId: number, d: { decision: Decision; rule?: string; reason?: string }): void {
    this.db.prepare('UPDATE calls SET decision = ?, rule = ?, reason = ? WHERE id = ?')
      .run(d.decision, d.rule ?? null, d.reason ?? null, callId);
  }

  createApproval(a: {
    callId: number | undefined; sessionId: string; server: string; tool: string; args: unknown;
    rule: string; reason: string | undefined; createdAt: number; expiresAt: number;
  }): number {
    const info = this.db.prepare(`
      INSERT INTO approvals (call_id, session_id, server, tool, args, rule, reason, status, created_at, expires_at)
      VALUES (?, ?, ?, ?, ?, ?, ?, 'pending', ?, ?)`)
      .run(a.callId ?? null, a.sessionId, a.server, a.tool, this.serialize(a.args).text, a.rule, a.reason ?? null, a.createdAt, a.expiresAt);
    return Number(info.lastInsertRowid);
  }

  getApproval(id: number): ApprovalRow | undefined {
    return this.db.prepare('SELECT * FROM approvals WHERE id = ?').get(id) as ApprovalRow | undefined;
  }

  /** Settle a pending approval. Returns false if someone else settled it first. */
  decideApproval(id: number, status: Exclude<ApprovalStatus, 'pending'>, by: string, at = Date.now()): boolean {
    return this.db.prepare(`UPDATE approvals SET status = ?, decided_by = ?, decided_at = ? WHERE id = ? AND status = 'pending'`)
      .run(status, by, at, id).changes === 1;
  }

  listApprovals(q: { status?: ApprovalStatus; limit?: number }): ApprovalRow[] {
    return this.db.prepare(`SELECT * FROM approvals ${q.status ? 'WHERE status = @status' : ''} ORDER BY id DESC LIMIT @limit`)
      .all({ status: q.status, limit: q.limit ?? 100 }) as ApprovalRow[];
  }

  getToolPin(server: string, tool: string): ToolPinRow | undefined {
    return this.db.prepare('SELECT * FROM tool_pins WHERE server = ? AND tool = ?').get(server, tool) as ToolPinRow | undefined;
  }

  listToolPins(q: { server?: string; status?: ToolPinStatus } = {}): ToolPinRow[] {
    const where: string[] = [];
    if (q.server) where.push('server = @server');
    if (q.status) where.push('status = @status');
    const sql = `SELECT * FROM tool_pins ${where.length ? 'WHERE ' + where.join(' AND ') : ''} ORDER BY server, tool`;
    return this.db.prepare(sql).all({ ...q }) as ToolPinRow[];
  }

  /** Inserts a new pin (TOFU) or refreshes last_seen if the existing trusted pin matches. */
  upsertToolPin(p: { server: string; tool: string; hash: string; definition: string; at: number }): void {
    this.db.prepare(`
      INSERT INTO tool_pins (server, tool, hash, definition, status, first_seen, last_seen)
      VALUES (@server, @tool, @hash, @definition, 'pinned', @at, @at)
      ON CONFLICT(server, tool) DO UPDATE SET last_seen = @at WHERE hash = @hash AND status = 'pinned'`).run(p);
  }

  /** Keeps the original trusted pin intact and records the unapproved change for inspection/approval. */
  markToolChanged(p: { server: string; tool: string; pendingHash: string; pendingDefinition: string; at: number }): void {
    this.db.prepare(`
      UPDATE tool_pins
      SET status = 'changed', pending_hash = @pendingHash, pending_definition = @pendingDefinition,
          changed_at = @at, last_seen = @at
      WHERE server = @server AND tool = @tool`).run(p);
  }

  /** Clears a pending change when the server reverts back to the pinned definition. */
  restoreToolPin(server: string, tool: string, at: number): void {
    this.db.prepare(`
      UPDATE tool_pins
      SET status = 'pinned', pending_hash = NULL, pending_definition = NULL, changed_at = NULL, last_seen = ?
      WHERE server = ? AND tool = ?`).run(at, server, tool);
  }

  /** Promotes changed tool pin(s) so the pending definition becomes the new trusted baseline. */
  approveToolPin(server: string, tool?: string, at = Date.now()): number {
    const where = tool ? 'server = ? AND tool = ?' : 'server = ?';
    const args = tool ? [at, server, tool] : [at, server];
    return this.db.prepare(`
      UPDATE tool_pins
      SET hash = pending_hash, definition = pending_definition, status = 'pinned',
          pending_hash = NULL, pending_definition = NULL, changed_at = NULL, last_seen = ?
      WHERE ${where} AND status = 'changed' AND pending_hash IS NOT NULL`).run(...args).changes;
  }

  /** Removes pin(s) so they are re-pinned on next tools/list. */
  resetToolPin(server: string, tool?: string): number {
    if (tool) return this.db.prepare('DELETE FROM tool_pins WHERE server = ? AND tool = ?').run(server, tool).changes;
    return this.db.prepare('DELETE FROM tool_pins WHERE server = ?').run(server).changes;
  }

  recordToolEvent(e: {
    sessionId?: string; server: string; tool: string; kind: ToolEventKind;
    severity?: string; hash?: string; prevHash?: string; findings?: unknown;
    action: ToolEventAction; at: number;
  }): number {
    const info = this.db.prepare(`
      INSERT INTO tool_events (session_id, server, tool, kind, severity, hash, prev_hash, findings, action, created_at)
      VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`)
      .run(
        e.sessionId ?? null, e.server, e.tool, e.kind, e.severity ?? null,
        e.hash ?? null, e.prevHash ?? null, e.findings !== undefined ? this.serialize(e.findings).text : null,
        e.action, e.at,
      );
    return Number(info.lastInsertRowid);
  }

  listToolEvents(q: { server?: string; tool?: string; kind?: ToolEventKind; limit?: number } = {}): ToolEventRow[] {
    const where: string[] = [];
    if (q.server) where.push('server = @server');
    if (q.tool) where.push('tool = @tool');
    if (q.kind) where.push('kind = @kind');
    const sql = `SELECT * FROM tool_events ${where.length ? 'WHERE ' + where.join(' AND ') : ''}
                 ORDER BY created_at DESC, id DESC LIMIT @limit`;
    return this.db.prepare(sql).all({ ...q, limit: q.limit ?? 50 }) as ToolEventRow[];
  }

  recordOutputEvent(e: {
    callId?: number; sessionId?: string; server: string; tool?: string; kind: OutputEventKind;
    severity?: string; score?: number; findings?: unknown; action: OutputEventAction; at: number;
  }): number {
    const info = this.db.prepare(`
      INSERT INTO output_events (call_id, session_id, server, tool, kind, severity, score, findings, action, created_at)
      VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`)
      .run(
        e.callId ?? null, e.sessionId ?? null, e.server, e.tool ?? null, e.kind,
        e.severity ?? null, e.score ?? null, e.findings !== undefined ? this.serialize(e.findings).text : null,
        e.action, e.at,
      );
    return Number(info.lastInsertRowid);
  }

  listOutputEvents(q: { server?: string; tool?: string; kind?: OutputEventKind; limit?: number } = {}): OutputEventRow[] {
    const where: string[] = [];
    if (q.server) where.push('server = @server');
    if (q.tool) where.push('tool = @tool');
    if (q.kind) where.push('kind = @kind');
    const sql = `SELECT * FROM output_events ${where.length ? 'WHERE ' + where.join(' AND ') : ''}
                 ORDER BY created_at DESC, id DESC LIMIT @limit`;
    return this.db.prepare(sql).all({ ...q, limit: q.limit ?? 50 }) as OutputEventRow[];
  }

  close(): void {
    if (this.db.open) this.db.close();
  }

  private migrate(): void {
    const current = () => {
      const v = this.db.pragma('user_version', { simple: true }) as number;
      // Phase-1 databases have the calls table but no version number.
      const legacy = v === 0 && this.db.prepare("SELECT 1 FROM sqlite_master WHERE type = 'table' AND name = 'calls'").get();
      return legacy ? 1 : v;
    };
    if (current() >= MIGRATIONS.length) return;
    // Read the version again under the write lock: another process may have just upgraded the file.
    this.db.transaction(() => {
      for (let v = current(); v < MIGRATIONS.length; v++) this.db.exec(MIGRATIONS[v]!);
      this.db.pragma(`user_version = ${MIGRATIONS.length}`);
    }).immediate();
  }

  private serialize(v: unknown): { text: string | null; truncated: 0 | 1 } {
    if (v === undefined) return { text: null, truncated: 0 };
    const text = JSON.stringify(v);
    if (Buffer.byteLength(text) <= this.max) return { text, truncated: 0 };
    const cut = Buffer.from(text).subarray(0, this.max).toString('utf8').replace(/\uFFFD$/, '');
    return { text: `${cut}…[truncated ${Buffer.byteLength(text)} bytes]`, truncated: 1 };
  }
}

function toolName(method: string, params: unknown): string | null {
  if (method !== 'tools/call' || typeof params !== 'object' || params === null) return null;
  const name = (params as { name?: unknown }).name;
  return typeof name === 'string' ? name : null;
}
