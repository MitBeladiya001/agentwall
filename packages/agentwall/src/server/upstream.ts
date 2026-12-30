import { spawn, type ChildProcess } from 'node:child_process';
import { LineSplitter } from '../jsonrpc.js';
import type { HttpUpstreamConfig, StdioUpstreamConfig, UpstreamConfig } from './config.js';

export interface UpstreamConnection {
  send(line: string): void;
  close(): void;
}

export interface UpstreamCallbacks {
  onLine: (line: string) => void;
  onLog: (msg: string) => void;
  onClose?: () => void;
}

export function connectUpstream(config: UpstreamConfig, cb: UpstreamCallbacks): UpstreamConnection {
  return config.type === 'http' ? new HttpUpstream(config, cb) : new StdioUpstream(config, cb);
}

/** Spawns a stdio MCP server process for one agent session. */
class StdioUpstream implements UpstreamConnection {
  private readonly child: ChildProcess;
  private closed = false;

  constructor(cfg: StdioUpstreamConfig, cb: UpstreamCallbacks) {
    this.child = spawn(cfg.command, cfg.args, {
      stdio: ['pipe', 'pipe', 'inherit'],
      env: { ...process.env, ...cfg.env },
      cwd: cfg.cwd,
      shell: process.platform === 'win32',
    });

    const splitter = new LineSplitter((line) => cb.onLine(line), {
      onError: (e) => cb.onLog(`upstream framing error: ${e.message}`),
    });
    this.child.stdout!.on('data', (chunk: Buffer) => splitter.push(chunk));
    this.child.stdin!.on('error', (e) => cb.onLog(`upstream stdin: ${e.message}`));
    this.child.once('error', (e) => {
      cb.onLog(`could not start upstream "${cfg.command}": ${e.message}`);
      cb.onClose?.();
    });
    this.child.once('close', () => {
      splitter.flush();
      this.closed = true;
      cb.onClose?.();
    });
  }

  send(line: string): void {
    if (!this.closed && this.child.stdin && !this.child.stdin.destroyed) {
      this.child.stdin.write(line + '\n');
    }
  }

  close(): void {
    if (this.closed) return;
    this.closed = true;
    this.child.stdin?.end();
    const c = this.child;
    setTimeout(() => {
      if (c.exitCode === null && c.signalCode === null) c.kill('SIGTERM');
    }, 3000).unref();
    setTimeout(() => {
      if (c.exitCode === null && c.signalCode === null) c.kill('SIGKILL');
    }, 5000).unref();
  }
}

/** Forwards JSON-RPC lines to a remote Streamable HTTP MCP server (supports JSON and SSE responses). */
class HttpUpstream implements UpstreamConnection {
  private remoteSessionId?: string;
  private closed = false;
  private readonly ac = new AbortController();

  constructor(private readonly cfg: HttpUpstreamConfig, private readonly cb: UpstreamCallbacks) {}

  send(line: string): void {
    if (this.closed) return;
    void this.post(line);
  }

  private async post(line: string): Promise<void> {
    const headers: Record<string, string> = {
      'content-type': 'application/json',
      accept: 'application/json, text/event-stream',
      ...this.cfg.headers,
    };
    if (this.remoteSessionId) headers['mcp-session-id'] = this.remoteSessionId;

    try {
      const res = await fetch(this.cfg.url, {
        method: 'POST',
        headers,
        body: line,
        signal: this.ac.signal,
      });
      const sid = res.headers.get('mcp-session-id');
      if (sid) this.remoteSessionId = sid;

      if (res.status === 202 || res.status === 204) return;
      if (!res.ok) {
        const body = await res.text().catch(() => '');
        this.cb.onLog(`remote upstream ${this.cfg.url} returned HTTP ${res.status}: ${body.slice(0, 200)}`);
        this.replyRpcError(line, -32000, `upstream HTTP ${res.status}`);
        return;
      }

      const ct = (res.headers.get('content-type') ?? '').toLowerCase();
      if (ct.includes('text/event-stream')) {
        await this.readSse(res);
      } else {
        const text = (await res.text()).trim();
        if (!text) return;
        const parsed = JSON.parse(text);
        if (Array.isArray(parsed)) {
          for (const item of parsed) this.cb.onLine(JSON.stringify(item));
        } else {
          this.cb.onLine(text);
        }
      }
    } catch (e) {
      if (this.closed) return;
      const msg = (e as Error).message;
      this.cb.onLog(`remote upstream ${this.cfg.url} failed: ${msg}`);
      this.replyRpcError(line, -32000, `upstream unreachable: ${msg}`);
    }
  }

  private async readSse(res: Response): Promise<void> {
    if (!res.body) return;
    const reader = res.body.getReader();
    const decoder = new TextDecoder();
    let buf = '';
    let dataLines: string[] = [];

    const flushEvent = () => {
      if (!dataLines.length) return;
      const payload = dataLines.join('\n').trim();
      dataLines = [];
      if (payload) this.cb.onLine(payload);
    };

    while (!this.closed) {
      const { value, done } = await reader.read();
      if (done) break;
      buf += decoder.decode(value, { stream: true });
      let idx: number;
      while ((idx = buf.indexOf('\n')) !== -1) {
        const raw = buf.slice(0, idx).replace(/\r$/, '');
        buf = buf.slice(idx + 1);
        if (raw === '') flushEvent();
        else if (raw.startsWith('data:')) dataLines.push(raw.slice(5).trimStart());
      }
    }
    flushEvent();
  }

  private replyRpcError(reqLine: string, code: number, message: string): void {
    try {
      const msg = JSON.parse(reqLine) as { id?: unknown };
      if (msg.id !== undefined) {
        this.cb.onLine(JSON.stringify({ jsonrpc: '2.0', id: msg.id, error: { code, message } }));
      }
    } catch {
      // ignore non-JSON request
    }
  }

  close(): void {
    if (this.closed) return;
    this.closed = true;
    this.ac.abort();
    if (this.remoteSessionId) {
      void fetch(this.cfg.url, {
        method: 'DELETE',
        headers: { ...this.cfg.headers, 'mcp-session-id': this.remoteSessionId },
      }).catch(() => {});
    }
  }
}
