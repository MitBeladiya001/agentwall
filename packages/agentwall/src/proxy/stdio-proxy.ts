import { spawn, type ChildProcess } from 'node:child_process';
import { randomUUID } from 'node:crypto';
import type { Readable, Writable } from 'node:stream';
import { performance } from 'node:perf_hooks';
import { LineSplitter, classify } from '../jsonrpc.js';
import type { AuditStore, Direction } from '../audit/store.js';

export interface StdioProxyOptions {
  command: string;
  args: string[];
  /** Name used for this upstream server in the audit log. */
  serverName: string;
  /** Environment for the upstream server. Defaults to the full environment of this process. */
  env?: NodeJS.ProcessEnv;
  cwd?: string;
  audit?: AuditStore;
  sessionId?: string;
  /** Agent side. Defaults to process.stdin / process.stdout. */
  input?: Readable;
  output?: Writable;
  /** Diagnostics; never written to stdout, which carries the protocol. */
  log?: (msg: string) => void;
  /** How long to wait for the upstream to exit after the agent disconnects. Default 5000 ms. */
  shutdownGraceMs?: number;
}

const now = () => performance.timeOrigin + performance.now();
const opposite = (d: Direction): Direction => (d === 'client_to_server' ? 'server_to_client' : 'client_to_server');

/**
 * A transparent proxy between an MCP client on stdin/stdout and an upstream MCP server
 * spawned as a child process. Every line is forwarded byte-for-byte; parsed copies go to the audit log.
 */
export class StdioProxy {
  readonly sessionId: string;
  private child?: ChildProcess;
  /** `${direction}:${rpcId}` of an open request → audit row id */
  private pending = new Map<string, number>();
  private readonly log: (msg: string) => void;

  constructor(private readonly opts: StdioProxyOptions) {
    this.sessionId = opts.sessionId ?? randomUUID();
    this.log = opts.log ?? ((m) => process.stderr.write(`[agentwall] ${m}\n`));
  }

  /** Starts the upstream server and proxies until it exits. Resolves with its exit code. */
  run(): Promise<number> {
    const input = this.opts.input ?? process.stdin;
    const output = this.opts.output ?? process.stdout;

    return new Promise<number>((resolve) => {
      const child = spawn(this.opts.command, this.opts.args, {
        stdio: ['pipe', 'pipe', 'inherit'],
        env: this.opts.env ?? process.env,
        cwd: this.opts.cwd,
        shell: process.platform === 'win32',
      });
      this.child = child;

      const toServer = new LineSplitter((line) => this.handle('client_to_server', line, child.stdin!), {
        onError: (e) => this.log(`client: ${e.message}`),
      });
      const toClient = new LineSplitter((line) => this.handle('server_to_client', line, output), {
        onError: (e) => this.log(`server: ${e.message}`),
      });

      const onInput = (chunk: Buffer) => toServer.push(chunk);
      const onInputEnd = () => {
        toServer.flush();
        child.stdin?.end();
        const grace = this.opts.shutdownGraceMs ?? 5000;
        setTimeout(() => this.stop('SIGTERM'), grace).unref();
        setTimeout(() => this.stop('SIGKILL'), grace + 2000).unref();
      };
      input.on('data', onInput);
      input.once('end', onInputEnd);
      child.stdout!.on('data', (chunk: Buffer) => toClient.push(chunk));
      child.stdin!.on('error', (e) => this.log(`upstream stdin: ${e.message}`));

      let settled = false;
      const finish = (code: number) => {
        if (settled) return;
        settled = true;
        input.off('data', onInput);
        input.off('end', onInputEnd);
        resolve(code);
      };
      child.once('error', (e) => {
        this.log(`could not start upstream "${this.opts.command}": ${e.message}`);
        finish(127);
      });
      child.once('close', (code, signal) => {
        toClient.flush();
        if (this.pending.size) this.log(`upstream exited with ${this.pending.size} request(s) unanswered`);
        finish(code ?? (signal ? 128 + signalNumber(signal) : 1));
      });
    });
  }

  /** Forward a signal to the upstream server. */
  stop(signal: NodeJS.Signals = 'SIGTERM'): void {
    const c = this.child;
    if (c && c.exitCode === null && c.signalCode === null) c.kill(signal);
  }

  private handle(direction: Direction, line: string, dest: Writable): void {
    dest.write(line + '\n');
    try {
      this.audit(direction, line);
    } catch (e) {
      // Auditing must never break the agent's session.
      this.log(`audit failed: ${(e as Error).message}`);
    }
  }

  private audit(direction: Direction, line: string): void {
    let msg: unknown;
    try {
      msg = JSON.parse(line);
    } catch {
      this.log(`${direction}: forwarded a line that is not JSON`);
      return;
    }
    const store = this.opts.audit;
    const c = classify(msg);
    const m = msg as Record<string, unknown>;
    const base = { sessionId: this.sessionId, server: this.opts.serverName, direction };

    if (c.kind === 'request') {
      const id = store?.recordRequest({ ...base, rpcId: c.id, method: c.method, params: m.params, startedAt: now() });
      if (id !== undefined) this.pending.set(`${direction}:${c.id}`, id);
    } else if (c.kind === 'notification') {
      store?.recordNotification({ ...base, method: c.method, params: m.params, at: now() });
    } else if (c.kind === 'response') {
      const key = `${opposite(direction)}:${c.id}`;
      const callId = this.pending.get(key);
      if (callId === undefined) return;
      this.pending.delete(key);
      // A tool failure arrives as a successful JSON-RPC result with `isError: true`.
      const toolError = (m.result as { isError?: unknown } | undefined)?.isError === true;
      store?.recordResponse(callId, { result: m.result, error: m.error, isError: c.isError || toolError, endedAt: now() });
    }
  }
}

function signalNumber(signal: NodeJS.Signals): number {
  return ({ SIGHUP: 1, SIGINT: 2, SIGKILL: 9, SIGTERM: 15 } as Record<string, number>)[signal] ?? 0;
}
