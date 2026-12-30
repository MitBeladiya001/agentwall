import { spawn, type ChildProcess } from 'node:child_process';
import type { Readable, Writable } from 'node:stream';
import { LineSplitter } from '../jsonrpc.js';
import type { AuditStore } from '../audit/store.js';
import type { PolicyEngine } from '../policy/engine.js';
import type { ToolGuardConfig } from '../tools/guard.js';
import type { OutputGuardConfig } from '../output/guard.js';
import { Session } from '../session.js';

export interface StdioProxyOptions {
  command: string;
  args: string[];
  /** Name used for this upstream server in policies and the audit log. */
  serverName: string;
  /** Environment for the upstream server. Defaults to the full environment of this process. */
  env?: NodeJS.ProcessEnv;
  cwd?: string;
  audit?: AuditStore;
  /** Current policy; a getter so reloads apply to the next call. */
  policy?: () => PolicyEngine | undefined;
  notify?: (title: string, body: string) => void;
  sessionId?: string;
  /** Agent side. Defaults to process.stdin / process.stdout. */
  input?: Readable;
  output?: Writable;
  /** Diagnostics; never written to stdout, which carries the protocol. */
  log?: (msg: string) => void;
  /** How long to wait for the upstream to exit after the agent disconnects. Default 5000 ms. */
  shutdownGraceMs?: number;
  /** Overrides for tool-definition pinning and poisoning scanning. */
  tools?: Partial<ToolGuardConfig>;
  /** Overrides for output scanning and redaction. */
  outputGuard?: Partial<OutputGuardConfig>;
}

/**
 * Runs an upstream MCP server as a child process and connects it to the agent on stdin/stdout.
 * Framing and process handling live here; policy, approvals and auditing live in Session.
 */
export class StdioProxy {
  readonly session: Session;
  private child?: ChildProcess;
  private readonly log: (msg: string) => void;
  private toChild?: Writable;

  constructor(private readonly opts: StdioProxyOptions) {
    this.log = opts.log ?? ((m) => process.stderr.write(`[agentwall] ${m}\n`));
    const output = opts.output ?? process.stdout;
    this.session = new Session({
      serverName: opts.serverName,
      sessionId: opts.sessionId,
      audit: opts.audit,
      policy: opts.policy,
      notify: opts.notify,
      tools: opts.tools,
      outputGuard: opts.outputGuard,
      log: this.log,
      toClient: (line) => void output.write(line + '\n'),
      toServer: (line) => void this.toChild?.write(line + '\n'),
    });
  }

  get sessionId(): string {
    return this.session.sessionId;
  }

  /** Starts the upstream server and proxies until it exits. Resolves with its exit code. */
  run(): Promise<number> {
    const input = this.opts.input ?? process.stdin;

    return new Promise<number>((resolve) => {
      const child = spawn(this.opts.command, this.opts.args, {
        stdio: ['pipe', 'pipe', 'inherit'],
        env: this.opts.env ?? process.env,
        cwd: this.opts.cwd,
        shell: process.platform === 'win32',
      });
      this.child = child;
      this.toChild = child.stdin!;

      const fromClient = new LineSplitter((line) => {
        this.session.fromClient(line).catch((e) => this.log(`internal error: ${(e as Error).message}`));
      }, { onError: (e) => this.log(`client: ${e.message}`) });
      const fromServer = new LineSplitter((line) => this.session.fromServer(line), {
        onError: (e) => this.log(`server: ${e.message}`),
      });

      const onInput = (chunk: Buffer) => fromClient.push(chunk);
      const onInputEnd = () => {
        fromClient.flush();
        this.session.close();
        child.stdin?.end();
        const grace = this.opts.shutdownGraceMs ?? 5000;
        setTimeout(() => this.stop('SIGTERM'), grace).unref();
        setTimeout(() => this.stop('SIGKILL'), grace + 2000).unref();
      };
      input.on('data', onInput);
      input.once('end', onInputEnd);
      child.stdout!.on('data', (chunk: Buffer) => fromServer.push(chunk));
      child.stdin!.on('error', (e) => this.log(`upstream stdin: ${e.message}`));

      let settled = false;
      const finish = (code: number) => {
        if (settled) return;
        settled = true;
        this.session.close();
        input.off('data', onInput);
        input.off('end', onInputEnd);
        resolve(code);
      };
      child.once('error', (e) => {
        this.log(`could not start upstream "${this.opts.command}": ${e.message}`);
        finish(127);
      });
      child.once('close', (code, signal) => {
        fromServer.flush();
        finish(code ?? (signal ? 128 + signalNumber(signal) : 1));
      });
    });
  }

  /** Forward a signal to the upstream server. */
  stop(signal: NodeJS.Signals = 'SIGTERM'): void {
    const c = this.child;
    if (c && c.exitCode === null && c.signalCode === null) c.kill(signal);
  }
}

function signalNumber(signal: NodeJS.Signals): number {
  return ({ SIGHUP: 1, SIGINT: 2, SIGKILL: 9, SIGTERM: 15 } as Record<string, number>)[signal] ?? 0;
}
