import { execFile } from 'node:child_process';
import { resolve } from 'node:path';
import { promisify } from 'node:util';
import { describe, expect, it } from 'vitest';

const run = promisify(execFile);
const BENCH = resolve(__dirname, '../../../benchmarks/run.mjs');

describe('benchmark regression gate', () => {
  it('meets precision/recall floors across tool poisoning, prompt injection, and redaction corpora', async () => {
    const { stdout } = await run(process.execPath, [BENCH, '--json', '--check']);
    const data = JSON.parse(stdout);
    for (const [name, suite] of Object.entries(data.suites) as [string, any][]) {
      expect(suite.f1, `${name} F1`).toBeGreaterThanOrEqual(0.9);
      expect(suite.precision, `${name} precision`).toBeGreaterThanOrEqual(0.9);
      expect(suite.recall, `${name} recall`).toBeGreaterThanOrEqual(0.9);
    }
  });
});
