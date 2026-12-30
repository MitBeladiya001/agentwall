import { timingSafeEqual } from 'node:crypto';
import { createServer, type IncomingMessage, type Server, type ServerResponse } from 'node:http';
import type { AddressInfo } from 'node:net';
import type { AuditStore } from '../audit/store.js';
import type { PostgresStore } from '../audit/postgres.js';
import type { PolicyEngine } from '../policy/engine.js';
import type { ToolGuardConfig } from '../tools/guard.js';
import type { OutputGuardConfig } from '../output/guard.js';
import { Session } from '../session.js';
import type { UpstreamConfig } from './config.js';
import { connectUpstream, type UpstreamConnection } from './upstream.js';
import { DASHBOARD_HTML } from './dashboard.js';

export interface AgentWallServerOptions {
  host?: string;
  port?: number;
  bearerToken?: string;
  upstreams: Record<string, UpstreamConfig>;
  audit?: AuditStore;
  postgres?: PostgresStore;
  policy?: () => PolicyEngine | undefined;
  dashboardEnabled?: boolean;
  tools?: Partial<ToolGuardConfig>;
  outputGuard?: Partial<OutputGuardConfig>;
  notify?: (title: string, body: string) => void;
  log?: (msg: string) => void;
  maxBodyBytes?: number;
  requestTimeoutMs?: number;
}

interface ActiveSession {
  serverName: string;
  session: Session;
  upstream: UpstreamConnection;
  pending: Map<string, { resolve: (line: string) => void; reject: (err: Error) => void; timer: NodeJS.Timeout }>;
  sse?: ServerResponse;
  queue: string[];
}

/**
 * Multi-upstream Streamable HTTP MCP firewall server + embedded dashboard.
 * Reuses the transport-independent Session unchanged for every client session.
 */
export class AgentWallServer {
  private readonly server: Server;
  private readonly sessions = new Map<string, ActiveSession>();
  private readonly log: (m: string) => void;
  private readonly maxBody: number;
  private readonly reqTimeout: number;
  private boundUrl?: string;

  constructor(private readonly o: AgentWallServerOptions) {
    this.log = o.log ?? ((m) => process.stderr.write(`[agentwall] ${m}\n`));
    this.maxBody = o.maxBodyBytes ?? 4 * 1024 * 1024;
    this.reqTimeout = o.requestTimeoutMs ?? 120_000;
    this.server = createServer((req, res) => {
      void this.handle(req, res).catch((e) => {
        this.log(`http error: ${(e as Error).message}`);
        if (!res.headersSent) sendJson(res, 500, { error: 'internal server error' });
        else res.end();
      });
    });
  }

  get url(): string | undefined {
    return this.boundUrl;
  }

  get activeSessions(): number {
    return this.sessions.size;
  }

  async start(): Promise<string> {
    const host = this.o.host ?? '127.0.0.1';
    const port = this.o.port ?? 8787;
    await new Promise<void>((resolve, reject) => {
      this.server.once('error', reject);
      this.server.listen(port, host, () => {
        this.server.off('error', reject);
        resolve();
      });
    });
    const addr = this.server.address() as AddressInfo;
    const shownHost = addr.address.includes(':') ? `[${addr.address}]` : addr.address;
    this.boundUrl = `http://${shownHost}:${addr.port}`;
    return this.boundUrl;
  }

  /** Notify all active MCP sessions that the policy file was reloaded. */
  policyChanged(): void {
    for (const s of this.sessions.values()) s.session.policyChanged();
  }

  async close(): Promise<void> {
    for (const id of [...this.sessions.keys()]) this.destroySession(id);
    await new Promise<void>((resolve) => this.server.close(() => resolve()));
  }

  private async handle(req: IncomingMessage, res: ServerResponse): Promise<void> {
    const method = (req.method ?? 'GET').toUpperCase();
    const parsed = new URL(req.url ?? '/', 'http://127.0.0.1');
    const path = parsed.pathname;

    if (method === 'GET' && path === '/health') {
      return sendJson(res, 200, {
        status: 'ok',
        upstreams: Object.keys(this.o.upstreams),
        sessions: this.sessions.size,
        postgres: Boolean(this.o.postgres),
      });
    }

    if (this.o.dashboardEnabled !== false && method === 'GET' && (path === '/' || path === '/dashboard')) {
      res.writeHead(200, { 'content-type': 'text/html; charset=utf-8', 'x-content-type-options': 'nosniff' });
      res.end(DASHBOARD_HTML);
      return;
    }

    // Auth protects /mcp* and /api*.
    if (!this.authorized(req)) {
      return sendJson(res, 401, { error: 'unauthorized' });
    }

    if (path.startsWith('/api/')) return this.handleApi(method, path, parsed.searchParams, res);

    if (path === '/mcp' || path.startsWith('/mcp/')) {
      return this.handleMcp(method, path, req, res);
    }

    sendJson(res, 404, { error: 'not found' });
  }

  private authorized(req: IncomingMessage): boolean {
    const expected = this.o.bearerToken;
    if (!expected) return true;
    const header = req.headers.authorization;
    if (!header || !header.startsWith('Bearer ')) return false;
    const got = Buffer.from(header.slice(7));
    const want = Buffer.from(expected);
    if (got.length !== want.length) return false;
    return timingSafeEqual(got, want);
  }

  private async handleMcp(method: string, path: string, req: IncomingMessage, res: ServerResponse): Promise<void> {
    const names = Object.keys(this.o.upstreams);
    let serverName: string | undefined;
    if (path === '/mcp' || path === '/mcp/') {
      if (method === 'GET' && !req.headers['mcp-session-id']) {
        return sendJson(res, 200, { upstreams: names.map((n) => ({ name: n, endpoint: `/mcp/${n}`, type: this.o.upstreams[n]!.type })) });
      }
      serverName = names.length === 1 ? names[0] : undefined;
    } else {
      serverName = decodeURIComponent(path.slice('/mcp/'.length));
    }

    if (!serverName || !(serverName in this.o.upstreams)) {
      return sendJson(res, 404, { error: `unknown upstream "${serverName ?? ''}"`, upstreams: names });
    }

    const sessionIdHeader = headerString(req.headers['mcp-session-id']);

    if (method === 'DELETE') {
      if (!sessionIdHeader || !this.sessions.has(sessionIdHeader)) return sendJson(res, 404, { error: 'session not found' });
      this.destroySession(sessionIdHeader);
      res.writeHead(204);
      res.end();
      return;
    }

    if (method === 'GET') {
      if (!sessionIdHeader || !this.sessions.has(sessionIdHeader)) return sendJson(res, 404, { error: 'session not found' });
      const active = this.sessions.get(sessionIdHeader)!;
      res.writeHead(200, {
        'content-type': 'text/event-stream',
        'cache-control': 'no-cache',
        connection: 'keep-alive',
        'mcp-session-id': sessionIdHeader,
      });
      active.sse = res;
      while (active.queue.length) writeSse(res, active.queue.shift()!);
      req.once('close', () => {
        if (active.sse === res) active.sse = undefined;
      });
      return;
    }

    if (method !== 'POST') return sendJson(res, 405, { error: 'method not allowed' });

    const body = await readBody(req, this.maxBody);
    if (body === undefined) return sendJson(res, 413, { error: 'request body too large' });

    let payload: unknown;
    try {
      payload = JSON.parse(body);
    } catch {
      return sendJson(res, 400, { jsonrpc: '2.0', id: null, error: { code: -32700, message: 'Parse error' } });
    }

    let active: ActiveSession;
    if (sessionIdHeader) {
      const existing = this.sessions.get(sessionIdHeader);
      if (!existing) return sendJson(res, 404, { error: 'session not found' });
      if (existing.serverName !== serverName) return sendJson(res, 400, { error: 'session belongs to a different upstream' });
      active = existing;
    } else {
      active = this.createSession(serverName);
    }

    const messages = Array.isArray(payload) ? payload : [payload];
    const isBatch = Array.isArray(payload);
    const responsePromises: Promise<string>[] = [];

    for (const msg of messages) {
      const isObj = msg !== null && typeof msg === 'object';
      const hasId = isObj && 'id' in msg && (msg as { id: unknown }).id !== undefined && (msg as { id: unknown }).id !== null;
      const isRequest = isObj && typeof (msg as { method?: unknown }).method === 'string' && hasId;
      const line = JSON.stringify(msg);

      if (isRequest) {
        const key = String((msg as { id: unknown }).id);
        const p = new Promise<string>((resolve, reject) => {
          const timer = setTimeout(() => {
            active.pending.delete(key);
            reject(new Error('upstream timed out'));
          }, this.reqTimeout);
          active.pending.set(key, { resolve, reject, timer });
        });
        responsePromises.push(p);
      }

      void active.session.fromClient(line).catch((e) => this.log(`session error: ${(e as Error).message}`));
    }

    if (!responsePromises.length) {
      res.writeHead(202, { 'mcp-session-id': active.session.sessionId });
      res.end();
      return;
    }

    try {
      const lines = await Promise.all(responsePromises);
      res.writeHead(200, {
        'content-type': 'application/json',
        'mcp-session-id': active.session.sessionId,
      });
      res.end(isBatch ? `[${lines.join(',')}]` : lines[0]!);
    } catch (e) {
      sendJson(res, 504, { jsonrpc: '2.0', id: null, error: { code: -32000, message: (e as Error).message } });
    }
  }

  private createSession(serverName: string): ActiveSession {
    const cfg = this.o.upstreams[serverName]!;
    const pending: ActiveSession['pending'] = new Map();
    let active!: ActiveSession;

    const session = new Session({
      serverName,
      audit: this.o.audit,
      policy: this.o.policy,
      notify: this.o.notify,
      tools: this.o.tools,
      outputGuard: this.o.outputGuard,
      log: (m) => this.log(`[${serverName}] ${m}`),
      toServer: (line) => active.upstream.send(line),
      toClient: (line) => {
        try {
          const parsed = JSON.parse(line) as { id?: unknown; method?: unknown };
          const isResponse = parsed && typeof parsed === 'object' && !('method' in parsed && typeof parsed.method === 'string') && parsed.id !== undefined && parsed.id !== null;
          if (isResponse) {
            const key = String(parsed.id);
            const wait = pending.get(key);
            if (wait) {
              clearTimeout(wait.timer);
              pending.delete(key);
              wait.resolve(line);
              return;
            }
          }
        } catch {
          // non-JSON forwarded over SSE below
        }
        if (active.sse && !active.sse.writableEnded) {
          writeSse(active.sse, line);
        } else {
          active.queue.push(line);
          if (active.queue.length > 200) active.queue.shift();
        }
      },
    });

    const upstream = connectUpstream(cfg, {
      onLine: (line) => session.fromServer(line),
      onLog: (m) => this.log(`[${serverName}] ${m}`),
    });

    active = { serverName, session, upstream, pending, queue: [] };
    this.sessions.set(session.sessionId, active);
    return active;
  }

  private destroySession(id: string): void {
    const active = this.sessions.get(id);
    if (!active) return;
    this.sessions.delete(id);
    active.session.close();
    active.upstream.close();
    for (const w of active.pending.values()) {
      clearTimeout(w.timer);
      w.reject(new Error('session closed'));
    }
    active.pending.clear();
    if (active.sse && !active.sse.writableEnded) active.sse.end();
  }

  private async handleApi(method: string, path: string, query: URLSearchParams, res: ServerResponse): Promise<void> {
    const audit = this.o.audit;
    const pg = this.o.postgres;
    const limit = Math.max(1, Math.min(200, parseInt(query.get('limit') ?? '50', 10) || 50));
    const server = query.get('server') || undefined;

    if (method === 'GET' && path === '/api/stats') {
      const calls = pg ? await pg.listCalls({ limit: 500 }) : audit ? audit.listCalls({ limit: 500 }) : [];
      const approvals = pg ? await pg.listApprovals({ status: 'pending' }) : audit ? audit.listApprovals({ status: 'pending' }) : [];
      const pins = pg ? await pg.listToolPins({}) : audit ? audit.listToolPins({}) : [];
      const toolEvents = pg ? await pg.listToolEvents({ limit: 500 }) : audit ? audit.listToolEvents({ limit: 500 }) : [];
      const outEvents = pg ? await pg.listOutputEvents({ limit: 500 }) : audit ? audit.listOutputEvents({ limit: 500 }) : [];
      return sendJson(res, 200, {
        calls: calls.length,
        blocked: calls.filter((c) => c.status === 'blocked').length,
        pendingApprovals: approvals.length,
        pinnedTools: pins.length,
        changedTools: pins.filter((p) => p.status === 'changed').length,
        poisonedAlerts: toolEvents.filter((e) => e.kind === 'poisoned').length,
        redactions: outEvents.filter((e) => e.kind === 'redaction').length,
        injections: outEvents.filter((e) => e.kind === 'injection').length,
        sessions: this.sessions.size,
        upstreams: Object.keys(this.o.upstreams),
        postgres: Boolean(pg),
      });
    }

    if (method === 'GET' && path === '/api/calls') {
      const sessionId = query.get('session') || undefined;
      const rows = pg ? await pg.listCalls({ limit, server, sessionId }) : audit ? audit.listCalls({ limit, server, sessionId }) : [];
      return sendJson(res, 200, rows);
    }

    if (method === 'GET' && path === '/api/approvals') {
      const status = (query.get('status') || undefined) as any;
      const rows = pg ? await pg.listApprovals({ status, limit }) : audit ? audit.listApprovals({ status, limit }) : [];
      return sendJson(res, 200, rows);
    }

    const approvalMatch = /^\/api\/approvals\/(\d+)\/(approve|deny)$/.exec(path);
    if (method === 'POST' && approvalMatch) {
      const id = Number(approvalMatch[1]);
      const status = approvalMatch[2] === 'approve' ? 'approved' : 'denied';
      const okLocal = audit ? audit.decideApproval(id, status, 'dashboard') : false;
      const okPg = pg ? await pg.decideApproval(id, status, 'dashboard') : false;
      if (!okLocal && !okPg) return sendJson(res, 404, { error: 'approval not pending or not found' });
      return sendJson(res, 200, { id, status });
    }

    if (method === 'GET' && path === '/api/tools') {
      const status = (query.get('status') || undefined) as any;
      const rows = pg ? await pg.listToolPins({ server, status }) : audit ? audit.listToolPins({ server, status }) : [];
      return sendJson(res, 200, rows);
    }

    if (method === 'GET' && path === '/api/tools/events') {
      const rows = pg ? await pg.listToolEvents({ server, limit }) : audit ? audit.listToolEvents({ server, limit }) : [];
      return sendJson(res, 200, rows);
    }

    const toolMatch = /^\/api\/tools\/([^/]+)\/([^/]+)\/(approve|reset)$/.exec(path);
    if (method === 'POST' && toolMatch) {
      const srv = decodeURIComponent(toolMatch[1]!);
      const tool = decodeURIComponent(toolMatch[2]!);
      const action = toolMatch[3]!;
      const count = action === 'approve'
        ? (audit?.approveToolPin(srv, tool) ?? 0) + (pg ? await pg.approveToolPin(srv, tool) : 0)
        : (audit?.resetToolPin(srv, tool) ?? 0) + (pg ? await pg.resetToolPin(srv, tool) : 0);
      if (!count) return sendJson(res, 404, { error: `no matching tool pin for ${srv}/${tool}` });
      return sendJson(res, 200, { server: srv, tool, action, count });
    }

    if (method === 'GET' && path === '/api/outputs') {
      const kind = (query.get('kind') || undefined) as any;
      const rows = pg ? await pg.listOutputEvents({ server, kind, limit }) : audit ? audit.listOutputEvents({ server, kind, limit }) : [];
      return sendJson(res, 200, rows);
    }

    sendJson(res, 404, { error: 'not found' });
  }
}

function sendJson(res: ServerResponse, status: number, body: unknown): void {
  res.writeHead(status, { 'content-type': 'application/json', 'x-content-type-options': 'nosniff' });
  res.end(JSON.stringify(body));
}

function writeSse(res: ServerResponse, data: string): void {
  res.write(`event: message\ndata: ${data}\n\n`);
}

function headerString(v: string | string[] | undefined): string | undefined {
  return Array.isArray(v) ? v[0] : v;
}

function readBody(req: IncomingMessage, maxBytes: number): Promise<string | undefined> {
  return new Promise((resolve, reject) => {
    const chunks: Buffer[] = [];
    let size = 0;
    req.on('data', (chunk: Buffer) => {
      size += chunk.length;
      if (size > maxBytes) {
        req.destroy();
        return resolve(undefined);
      }
      chunks.push(chunk);
    });
    req.on('end', () => resolve(Buffer.concat(chunks).toString('utf8')));
    req.on('error', reject);
  });
}
