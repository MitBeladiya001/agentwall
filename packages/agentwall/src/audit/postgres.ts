import type {
  ApprovalRow,
  ApprovalStatus,
  CallRow,
  Decision,
  Direction,
  OutputEventKind,
  OutputEventRow,
  ToolEventKind,
  ToolEventRow,
  ToolPinRow,
  ToolPinStatus,
} from './store.js';
import type { RpcId } from '../jsonrpc.js';

/** Minimal subset of `pg.Pool` so PostgresStore stays testable without a live database. */
export interface PgPoolLike {
  query<R = Record<string, unknown>>(text: string, values?: unknown[]): Promise<{ rows: R[]; rowCount?: number | null }>;
  end(): Promise<void>;
}

/** Numbered Postgres schema migrations matching the SQLite AuditStore schema. */
export const POSTGRES_MIGRATIONS: string[] = [
  // 1: calls
  `
CREATE TABLE IF NOT EXISTS calls (
  id          BIGSERIAL PRIMARY KEY,
  session_id  TEXT             NOT NULL,
  server      TEXT             NOT NULL,
  direction   TEXT             NOT NULL,
  kind        TEXT             NOT NULL,
  rpc_id      TEXT,
  method      TEXT             NOT NULL,
  tool        TEXT,
  params      TEXT,
  result      TEXT,
  error       TEXT,
  status      TEXT             NOT NULL,
  started_at  DOUBLE PRECISION NOT NULL,
  ended_at    DOUBLE PRECISION,
  latency_ms  DOUBLE PRECISION,
  truncated   INTEGER          NOT NULL DEFAULT 0,
  decision    TEXT,
  rule        TEXT,
  reason      TEXT
);
CREATE INDEX IF NOT EXISTS calls_session ON calls(session_id, started_at);
CREATE INDEX IF NOT EXISTS calls_server  ON calls(server, started_at);
`,
  // 2: approvals
  `
CREATE TABLE IF NOT EXISTS approvals (
  id          BIGSERIAL PRIMARY KEY,
  call_id     BIGINT,
  session_id  TEXT             NOT NULL,
  server      TEXT             NOT NULL,
  tool        TEXT             NOT NULL,
  args        TEXT,
  rule        TEXT,
  reason      TEXT,
  status      TEXT             NOT NULL,
  created_at  DOUBLE PRECISION NOT NULL,
  expires_at  DOUBLE PRECISION NOT NULL,
  decided_at  DOUBLE PRECISION,
  decided_by  TEXT
);
CREATE INDEX IF NOT EXISTS approvals_status ON approvals(status, created_at);
`,
  // 3: tool_pins and tool_events
  `
CREATE TABLE IF NOT EXISTS tool_pins (
  server             TEXT             NOT NULL,
  tool               TEXT             NOT NULL,
  hash               TEXT             NOT NULL,
  definition         TEXT             NOT NULL,
  status             TEXT             NOT NULL DEFAULT 'pinned',
  first_seen         DOUBLE PRECISION NOT NULL,
  last_seen          DOUBLE PRECISION NOT NULL,
  changed_at         DOUBLE PRECISION,
  pending_hash       TEXT,
  pending_definition TEXT,
  PRIMARY KEY (server, tool)
);
CREATE TABLE IF NOT EXISTS tool_events (
  id         BIGSERIAL PRIMARY KEY,
  session_id TEXT,
  server     TEXT             NOT NULL,
  tool       TEXT             NOT NULL,
  kind       TEXT             NOT NULL,
  severity   TEXT,
  hash       TEXT,
  prev_hash  TEXT,
  findings   TEXT,
  action     TEXT             NOT NULL,
  created_at DOUBLE PRECISION NOT NULL
);
CREATE INDEX IF NOT EXISTS tool_events_server ON tool_events(server, tool, created_at);
`,
  // 4: output_events
  `
CREATE TABLE IF NOT EXISTS output_events (
  id         BIGSERIAL PRIMARY KEY,
  call_id    BIGINT,
  session_id TEXT,
  server     TEXT             NOT NULL,
  tool       TEXT,
  kind       TEXT             NOT NULL,
  severity   TEXT,
  score      DOUBLE PRECISION,
  findings   TEXT,
  action     TEXT             NOT NULL,
  created_at DOUBLE PRECISION NOT NULL
);
CREATE INDEX IF NOT EXISTS output_events_server ON output_events(server, created_at);
`,
];

export interface PostgresOptions {
  maxPayloadBytes?: number;
}

/**
 * Async Postgres audit, approval, tool-pin, and event backend.
 * Uses `pg` via dynamic import so stdio users never need Postgres installed.
 */
export class PostgresStore {
  private readonly max: number;

  constructor(private readonly pool: PgPoolLike, opts: PostgresOptions = {}) {
    this.max = opts.maxPayloadBytes ?? 64 * 1024;
  }

  /** Connects to Postgres using the optional `pg` peer package and applies pending migrations. */
  static async connect(connectionString: string, opts: PostgresOptions = {}): Promise<PostgresStore> {
    let pgMod: { Pool?: new (cfg: { connectionString: string }) => PgPoolLike; default?: { Pool?: new (cfg: { connectionString: string }) => PgPoolLike } };
    try {
      const spec = 'pg';
      pgMod = (await import(spec)) as typeof pgMod;
    } catch {
      throw new Error('Postgres backend requires the "pg" package. Install it with: npm install pg');
    }
    const Pool = pgMod.Pool ?? pgMod.default?.Pool;
    if (!Pool) throw new Error('Loaded "pg" module did not export Pool');
    const store = new PostgresStore(new Pool({ connectionString }), opts);
    await store.migrate();
    return store;
  }

  async migrate(): Promise<void> {
    await this.pool.query(`
      CREATE TABLE IF NOT EXISTS agentwall_migrations (
        version    INTEGER          PRIMARY KEY,
        applied_at DOUBLE PRECISION NOT NULL
      )`);
    const res = await this.pool.query<{ version: number }>('SELECT version FROM agentwall_migrations ORDER BY version');
    const applied = new Set(res.rows.map((r) => Number(r.version)));
    for (let i = 0; i < POSTGRES_MIGRATIONS.length; i++) {
      const version = i + 1;
      if (applied.has(version)) continue;
      await this.pool.query(POSTGRES_MIGRATIONS[i]!);
      await this.pool.query('INSERT INTO agentwall_migrations (version, applied_at) VALUES ($1, $2) ON CONFLICT (version) DO NOTHING', [
        version,
        Date.now(),
      ]);
    }
  }

  async recordRequest(r: {
    sessionId: string; server: string; direction: Direction; rpcId: RpcId;
    method: string; params: unknown; startedAt: number;
  }): Promise<number> {
    const p = this.serialize(r.params);
    const tool = r.method === 'tools/call' && typeof r.params === 'object' && r.params !== null && typeof (r.params as { name?: unknown }).name === 'string'
      ? (r.params as { name: string }).name
      : null;
    const res = await this.pool.query<{ id: string | number }>(
      `INSERT INTO calls (session_id, server, direction, kind, rpc_id, method, tool, params, status, started_at, truncated)
       VALUES ($1, $2, $3, 'request', $4, $5, $6, $7, 'pending', $8, $9)
       RETURNING id`,
      [r.sessionId, r.server, r.direction, String(r.rpcId), r.method, tool, p.text, r.startedAt, p.truncated],
    );
    return Number(res.rows[0]!.id);
  }

  async recordResponse(callId: number, r: { result?: unknown; error?: unknown; isError: boolean; blocked?: boolean; endedAt: number }): Promise<void> {
    const res = this.serialize(r.result);
    const err = this.serialize(r.error);
    const status = r.blocked ? 'blocked' : r.isError ? 'error' : 'ok';
    await this.pool.query(
      `UPDATE calls
       SET result = $1, error = $2, status = $3, ended_at = $4,
           latency_ms = $4 - started_at, truncated = truncated | $5
       WHERE id = $6`,
      [res.text, err.text, status, r.endedAt, res.truncated | err.truncated, callId],
    );
  }

  async recordNotification(n: { sessionId: string; server: string; direction: Direction; method: string; params: unknown; at: number }): Promise<void> {
    const p = this.serialize(n.params);
    await this.pool.query(
      `INSERT INTO calls (session_id, server, direction, kind, rpc_id, method, tool, params, status, started_at, ended_at, truncated)
       VALUES ($1, $2, $3, 'notification', NULL, $4, NULL, $5, 'ok', $6, $6, $7)`,
      [n.sessionId, n.server, n.direction, n.method, p.text, n.at, p.truncated],
    );
  }

  async recordDecision(callId: number, d: { decision: Decision; rule?: string; reason?: string }): Promise<void> {
    await this.pool.query('UPDATE calls SET decision = $1, rule = $2, reason = $3 WHERE id = $4', [
      d.decision, d.rule ?? null, d.reason ?? null, callId,
    ]);
  }

  async listCalls(q: { limit: number; sessionId?: string; server?: string }): Promise<CallRow[]> {
    const where: string[] = [];
    const params: unknown[] = [];
    if (q.sessionId) { params.push(q.sessionId); where.push(`session_id = $${params.length}`); }
    if (q.server) { params.push(q.server); where.push(`server = $${params.length}`); }
    params.push(q.limit);
    const res = await this.pool.query<CallRow>(
      `SELECT * FROM calls ${where.length ? 'WHERE ' + where.join(' AND ') : ''} ORDER BY started_at DESC, id DESC LIMIT $${params.length}`,
      params,
    );
    return res.rows;
  }

  async createApproval(a: {
    callId: number | undefined; sessionId: string; server: string; tool: string; args: unknown;
    rule: string; reason: string | undefined; createdAt: number; expiresAt: number;
  }): Promise<number> {
    const res = await this.pool.query<{ id: string | number }>(
      `INSERT INTO approvals (call_id, session_id, server, tool, args, rule, reason, status, created_at, expires_at)
       VALUES ($1, $2, $3, $4, $5, $6, $7, 'pending', $8, $9)
       RETURNING id`,
      [a.callId ?? null, a.sessionId, a.server, a.tool, this.serialize(a.args).text, a.rule, a.reason ?? null, a.createdAt, a.expiresAt],
    );
    return Number(res.rows[0]!.id);
  }

  async getApproval(id: number): Promise<ApprovalRow | undefined> {
    const res = await this.pool.query<ApprovalRow>('SELECT * FROM approvals WHERE id = $1', [id]);
    return res.rows[0];
  }

  async decideApproval(id: number, status: Exclude<ApprovalStatus, 'pending'>, by: string, at = Date.now()): Promise<boolean> {
    const res = await this.pool.query(
      `UPDATE approvals SET status = $1, decided_by = $2, decided_at = $3 WHERE id = $4 AND status = 'pending'`,
      [status, by, at, id],
    );
    return (res.rowCount ?? 0) === 1;
  }

  async listApprovals(q: { status?: ApprovalStatus; limit?: number } = {}): Promise<ApprovalRow[]> {
    const params: unknown[] = [];
    const where = q.status ? (params.push(q.status), `WHERE status = $1`) : '';
    params.push(q.limit ?? 100);
    const res = await this.pool.query<ApprovalRow>(
      `SELECT * FROM approvals ${where} ORDER BY id DESC LIMIT $${params.length}`,
      params,
    );
    return res.rows;
  }

  async getToolPin(server: string, tool: string): Promise<ToolPinRow | undefined> {
    const res = await this.pool.query<ToolPinRow>('SELECT * FROM tool_pins WHERE server = $1 AND tool = $2', [server, tool]);
    return res.rows[0];
  }

  async listToolPins(q: { server?: string; status?: ToolPinStatus } = {}): Promise<ToolPinRow[]> {
    const where: string[] = [];
    const params: unknown[] = [];
    if (q.server) { params.push(q.server); where.push(`server = $${params.length}`); }
    if (q.status) { params.push(q.status); where.push(`status = $${params.length}`); }
    const res = await this.pool.query<ToolPinRow>(
      `SELECT * FROM tool_pins ${where.length ? 'WHERE ' + where.join(' AND ') : ''} ORDER BY server, tool`,
      params,
    );
    return res.rows;
  }

  async upsertToolPin(p: { server: string; tool: string; hash: string; definition: string; at: number }): Promise<void> {
    await this.pool.query(
      `INSERT INTO tool_pins (server, tool, hash, definition, status, first_seen, last_seen)
       VALUES ($1, $2, $3, $4, 'pinned', $5, $5)
       ON CONFLICT (server, tool) DO UPDATE SET last_seen = $5
       WHERE tool_pins.hash = $3 AND tool_pins.status = 'pinned'`,
      [p.server, p.tool, p.hash, p.definition, p.at],
    );
  }

  async markToolChanged(p: { server: string; tool: string; pendingHash: string; pendingDefinition: string; at: number }): Promise<void> {
    await this.pool.query(
      `UPDATE tool_pins
       SET status = 'changed', pending_hash = $1, pending_definition = $2, changed_at = $3, last_seen = $3
       WHERE server = $4 AND tool = $5`,
      [p.pendingHash, p.pendingDefinition, p.at, p.server, p.tool],
    );
  }

  async approveToolPin(server: string, tool?: string, at = Date.now()): Promise<number> {
    const params: unknown[] = [at, server];
    const extra = tool ? (params.push(tool), ' AND tool = $3') : '';
    const res = await this.pool.query(
      `UPDATE tool_pins
       SET hash = pending_hash, definition = pending_definition, status = 'pinned',
           pending_hash = NULL, pending_definition = NULL, changed_at = NULL, last_seen = $1
       WHERE server = $2${extra} AND status = 'changed' AND pending_hash IS NOT NULL`,
      params,
    );
    return res.rowCount ?? 0;
  }

  async resetToolPin(server: string, tool?: string): Promise<number> {
    const res = tool
      ? await this.pool.query('DELETE FROM tool_pins WHERE server = $1 AND tool = $2', [server, tool])
      : await this.pool.query('DELETE FROM tool_pins WHERE server = $1', [server]);
    return res.rowCount ?? 0;
  }

  async recordToolEvent(e: {
    sessionId?: string; server: string; tool: string; kind: ToolEventKind;
    severity?: string; hash?: string; prevHash?: string; findings?: unknown;
    action: ToolEventActionFallback; at: number;
  }): Promise<number> {
    const res = await this.pool.query<{ id: string | number }>(
      `INSERT INTO tool_events (session_id, server, tool, kind, severity, hash, prev_hash, findings, action, created_at)
       VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10)
       RETURNING id`,
      [
        e.sessionId ?? null, e.server, e.tool, e.kind, e.severity ?? null,
        e.hash ?? null, e.prevHash ?? null, e.findings !== undefined ? this.serialize(e.findings).text : null,
        e.action, e.at,
      ],
    );
    return Number(res.rows[0]!.id);
  }

  async listToolEvents(q: { server?: string; tool?: string; kind?: ToolEventKind; limit?: number } = {}): Promise<ToolEventRow[]> {
    const where: string[] = [];
    const params: unknown[] = [];
    if (q.server) { params.push(q.server); where.push(`server = $${params.length}`); }
    if (q.tool) { params.push(q.tool); where.push(`tool = $${params.length}`); }
    if (q.kind) { params.push(q.kind); where.push(`kind = $${params.length}`); }
    params.push(q.limit ?? 50);
    const res = await this.pool.query<ToolEventRow>(
      `SELECT * FROM tool_events ${where.length ? 'WHERE ' + where.join(' AND ') : ''} ORDER BY created_at DESC, id DESC LIMIT $${params.length}`,
      params,
    );
    return res.rows;
  }

  async recordOutputEvent(e: {
    callId?: number; sessionId?: string; server: string; tool?: string; kind: OutputEventKind;
    severity?: string; score?: number; findings?: unknown; action: string; at: number;
  }): Promise<number> {
    const res = await this.pool.query<{ id: string | number }>(
      `INSERT INTO output_events (call_id, session_id, server, tool, kind, severity, score, findings, action, created_at)
       VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10)
       RETURNING id`,
      [
        e.callId ?? null, e.sessionId ?? null, e.server, e.tool ?? null, e.kind,
        e.severity ?? null, e.score ?? null, e.findings !== undefined ? this.serialize(e.findings).text : null,
        e.action, e.at,
      ],
    );
    return Number(res.rows[0]!.id);
  }

  async listOutputEvents(q: { server?: string; tool?: string; kind?: OutputEventKind; limit?: number } = {}): Promise<OutputEventRow[]> {
    const where: string[] = [];
    const params: unknown[] = [];
    if (q.server) { params.push(q.server); where.push(`server = $${params.length}`); }
    if (q.tool) { params.push(q.tool); where.push(`tool = $${params.length}`); }
    if (q.kind) { params.push(q.kind); where.push(`kind = $${params.length}`); }
    params.push(q.limit ?? 50);
    const res = await this.pool.query<OutputEventRow>(
      `SELECT * FROM output_events ${where.length ? 'WHERE ' + where.join(' AND ') : ''} ORDER BY created_at DESC, id DESC LIMIT $${params.length}`,
      params,
    );
    return res.rows;
  }

  async close(): Promise<void> {
    await this.pool.end();
  }

  private serialize(v: unknown): { text: string | null; truncated: 0 | 1 } {
    if (v === undefined) return { text: null, truncated: 0 };
    const text = JSON.stringify(v);
    if (Buffer.byteLength(text) <= this.max) return { text, truncated: 0 };
    const cut = Buffer.from(text).subarray(0, this.max).toString('utf8').replace(/\uFFFD$/, '');
    return { text: `${cut}…[truncated ${Buffer.byteLength(text)} bytes]`, truncated: 1 };
  }
}

type ToolEventActionFallback = 'allow' | 'warn' | 'block' | 'approve';
