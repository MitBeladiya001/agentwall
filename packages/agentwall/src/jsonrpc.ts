import { StringDecoder } from 'node:string_decoder';

export type RpcId = string | number;

export type Classified =
  | { kind: 'request'; id: RpcId; method: string }
  | { kind: 'notification'; method: string }
  | { kind: 'response'; id: RpcId; isError: boolean }
  | { kind: 'unknown' };

/** Classify a parsed JSON value as a JSON-RPC 2.0 message without validating it further. */
export function classify(msg: unknown): Classified {
  if (typeof msg !== 'object' || msg === null || Array.isArray(msg)) return { kind: 'unknown' };
  const m = msg as Record<string, unknown>;
  const hasId = typeof m.id === 'string' || typeof m.id === 'number';
  if (typeof m.method === 'string') {
    return hasId ? { kind: 'request', id: m.id as RpcId, method: m.method } : { kind: 'notification', method: m.method };
  }
  if (hasId && ('result' in m || 'error' in m)) {
    return { kind: 'response', id: m.id as RpcId, isError: 'error' in m };
  }
  return { kind: 'unknown' };
}

export interface LineSplitterOptions {
  /** A line longer than this is dropped and reported through onError. Default 64 MiB. */
  maxLineBytes?: number;
  onError?: (err: Error) => void;
}

/**
 * Splits a byte stream into newline-delimited lines (the MCP stdio framing).
 * Empty lines are skipped and a trailing CR is removed.
 */
export class LineSplitter {
  private decoder = new StringDecoder('utf8');
  private buf = '';
  private readonly max: number;

  constructor(private readonly onLine: (line: string) => void, private readonly opts: LineSplitterOptions = {}) {
    this.max = opts.maxLineBytes ?? 64 * 1024 * 1024;
  }

  push(chunk: Buffer): void {
    this.buf += this.decoder.write(chunk);
    let nl: number;
    while ((nl = this.buf.indexOf('\n')) !== -1) {
      this.emit(this.buf.slice(0, nl));
      this.buf = this.buf.slice(nl + 1);
    }
    if (this.buf.length > this.max) {
      this.opts.onError?.(new Error(`line exceeds ${this.max} bytes; dropped`));
      this.buf = '';
    }
  }

  /** Emit whatever is left once the stream has ended. */
  flush(): void {
    this.buf += this.decoder.end();
    if (this.buf) this.emit(this.buf);
    this.buf = '';
  }

  private emit(line: string): void {
    const l = line.endsWith('\r') ? line.slice(0, -1) : line;
    if (l.trim()) this.onLine(l);
  }
}
