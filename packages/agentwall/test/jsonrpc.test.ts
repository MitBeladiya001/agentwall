import { describe, expect, it } from 'vitest';
import { LineSplitter, classify } from '../src/jsonrpc.js';

describe('LineSplitter', () => {
  it('emits complete lines across chunk boundaries and strips CR', () => {
    const lines: string[] = [];
    const s = new LineSplitter((l) => lines.push(l));
    s.push(Buffer.from('{"a":1}\n{"b"'));
    s.push(Buffer.from(':2}\r\n\n{"c":3}'));
    expect(lines).toEqual(['{"a":1}', '{"b":2}']);
    s.flush();
    expect(lines).toEqual(['{"a":1}', '{"b":2}', '{"c":3}']);
  });

  it('handles multi-byte UTF-8 split across chunks', () => {
    const lines: string[] = [];
    const s = new LineSplitter((l) => lines.push(l));
    const bytes = Buffer.from('"héllo ✓"\n');
    s.push(bytes.subarray(0, 3));
    s.push(bytes.subarray(3));
    expect(lines).toEqual(['"héllo ✓"']);
  });

  it('reports an overflow when a line exceeds the limit', () => {
    const errors: Error[] = [];
    const s = new LineSplitter(() => {}, { maxLineBytes: 8, onError: (e) => errors.push(e) });
    s.push(Buffer.from('0123456789abc'));
    expect(errors).toHaveLength(1);
  });
});

describe('classify', () => {
  it('recognises requests, notifications, responses and errors', () => {
    expect(classify({ jsonrpc: '2.0', id: 1, method: 'tools/call', params: {} })).toEqual({
      kind: 'request', id: 1, method: 'tools/call',
    });
    expect(classify({ jsonrpc: '2.0', method: 'notifications/initialized' })).toEqual({
      kind: 'notification', method: 'notifications/initialized',
    });
    expect(classify({ jsonrpc: '2.0', id: 'x', result: {} })).toEqual({ kind: 'response', id: 'x', isError: false });
    expect(classify({ jsonrpc: '2.0', id: 'x', error: { code: -1, message: 'no' } })).toEqual({
      kind: 'response', id: 'x', isError: true,
    });
  });

  it('treats batches and junk as unknown', () => {
    expect(classify([{ jsonrpc: '2.0', id: 1, method: 'a' }]).kind).toBe('unknown');
    expect(classify('hello').kind).toBe('unknown');
    expect(classify(null).kind).toBe('unknown');
  });
});
