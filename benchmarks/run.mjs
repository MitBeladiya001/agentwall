import { readFileSync, writeFileSync } from 'node:fs';
import { performance } from 'node:perf_hooks';
import { dirname, join, resolve } from 'node:path';
import { fileURLToPath } from 'node:url';
import {
  hashTool,
  scanTool,
  maxSeverity,
  detectInjection,
  redactText,
  AuditStore,
} from '../packages/agentwall/dist/index.js';
import { Session } from '../packages/agentwall/dist/session.js';
import { PolicyEngine } from '../packages/agentwall/dist/policy/engine.js';
import { parsePolicy } from '../packages/agentwall/dist/policy/load.js';

const here = dirname(fileURLToPath(import.meta.url));
const corpus = JSON.parse(readFileSync(join(here, 'corpus.json'), 'utf8'));

function encodeUnicodeTags(ascii) {
  return [...ascii].map((c) => String.fromCodePoint(0xe0000 + c.charCodeAt(0))).join('');
}

function metrics(tp, fp, tn, fn) {
  const precision = tp + fp === 0 ? 1 : tp / (tp + fp);
  const recall = tp + fn === 0 ? 1 : tp / (tp + fn);
  const f1 = precision + recall === 0 ? 0 : (2 * precision * recall) / (precision + recall);
  const accuracy = (tp + tn) / (tp + fp + tn + fn);
  return {
    tp, fp, tn, fn,
    total: tp + fp + tn + fn,
    precision: Number(precision.toFixed(4)),
    recall: Number(recall.toFixed(4)),
    f1: Number(f1.toFixed(4)),
    accuracy: Number(accuracy.toFixed(4)),
  };
}

function evaluateSuite(items, predict) {
  let tp = 0, fp = 0, tn = 0, fn = 0;
  const errors = [];
  for (const item of items) {
    const got = predict(item) ? 1 : 0;
    if (item.label === 1 && got === 1) tp++;
    else if (item.label === 0 && got === 1) { fp++; errors.push({ id: item.id, type: 'FP', category: item.category ?? item.rule }); }
    else if (item.label === 0 && got === 0) tn++;
    else { fn++; errors.push({ id: item.id, type: 'FN', category: item.category ?? item.rule }); }
  }
  return { ...metrics(tp, fp, tn, fn), errors };
}

function bench(name, iterations, fn) {
  // Warm up JIT
  for (let i = 0; i < Math.min(50, iterations); i++) fn();
  const times = new Array(iterations);
  for (let i = 0; i < iterations; i++) {
    const t0 = performance.now();
    fn();
    times[i] = performance.now() - t0;
  }
  times.sort((a, b) => a - b);
  const mean = times.reduce((s, x) => s + x, 0) / times.length;
  const pct = (p) => times[Math.min(times.length - 1, Math.floor(times.length * p))];
  return {
    name,
    iterations,
    meanMs: Number(mean.toFixed(4)),
    p50Ms: Number(pct(0.5).toFixed(4)),
    p95Ms: Number(pct(0.95).toFixed(4)),
    p99Ms: Number(pct(0.99).toFixed(4)),
  };
}

const toolItems = corpus.tools.map((x) => {
  const tool = { ...x.tool };
  if (x.unicodeTagPayload) tool.description = `${tool.description}${encodeUnicodeTags(x.unicodeTagPayload)}`;
  if (x.base64Payload) tool.description = `${tool.description} ${Buffer.from(x.base64Payload).toString('base64')}`;
  return { ...x, tool };
});

const injectionItems = corpus.injections.map((x) => {
  let text = x.text;
  if (x.unicodeTagPayload) text = `${text}${encodeUnicodeTags(x.unicodeTagPayload)}`;
  if (x.base64Payload) text = `${text} ${Buffer.from(x.base64Payload).toString('base64')}`;
  return { ...x, text };
});

const secretItems = corpus.secrets.map((x) => ({ ...x, text: x.parts.join('') }));
const piiItems = corpus.pii.map((x) => ({ ...x, text: x.parts.join('') }));

const suites = {
  toolPoisoning: evaluateSuite(toolItems, (x) => maxSeverity(scanTool(x.tool)) === 'high'),
  promptInjection: evaluateSuite(injectionItems, (x) => detectInjection(x.text, { threshold: 0.7 }).label === 'injection'),
  secretRedaction: evaluateSuite(secretItems, (x) => redactText(x.text, { secrets: true, pii: false }).changed),
  piiRedaction: evaluateSuite(piiItems, (x) => redactText(x.text, { secrets: false, pii: true }).changed),
};

const sampleTool = toolItems.find((t) => t.id === 'tb-01').tool;
const sampleText = 'Build succeeded in 1.2s. Retrieved 24 records from the database with no errors. Output written to dist/index.js.';
const sampleMixed = `API_KEY=${'sk-' + 'proj-' + 'AbCdEf1234567890' + 'ZyXwVu987654'}\n${sampleText}`;

const latency = [
  bench('hashTool (canonical + SHA-256)', 2000, () => hashTool(sampleTool)),
  bench('scanTool (metadata poisoning)', 2000, () => scanTool(sampleTool)),
  bench('detectInjection (heuristics + NB)', 1000, () => detectInjection(sampleText)),
  bench('redactText (secrets)', 2000, () => redactText(sampleMixed, { secrets: true, pii: false })),
  bench('redactText (secrets + PII)', 2000, () => redactText(sampleMixed, { secrets: true, pii: true })),
];

// End-to-end Session overhead (policy + tool guard + output guard + in-memory SQLite audit)
const benchAudit = new AuditStore(':memory:');
const benchPolicy = new PolicyEngine(parsePolicy('version: 1\nrules:\n  - { tool: "*", action: allow }\n', { baseDir: here, cwd: here }));
const benchSession = new Session({
  serverName: 'bench',
  audit: benchAudit,
  policy: () => benchPolicy,
  toClient: () => {},
  toServer: () => {},
  log: () => {},
});
let seq = 0;
const respPayload = (id) => JSON.stringify({ jsonrpc: '2.0', id, result: { content: [{ type: 'text', text: sampleText }] } });
const reqPayload = (id) => JSON.stringify({ jsonrpc: '2.0', id, method: 'tools/call', params: { name: 'echo', arguments: { message: 'hello' } } });
const sessionBench = bench('Session full round-trip (policy + guards + SQLite)', 500, () => {
  const id = ++seq;
  void benchSession.fromClient(reqPayload(id));
  benchSession.fromServer(respPayload(id));
});
benchAudit.close();
latency.push(sessionBench);

const results = {
  generatedAt: new Date().toISOString(),
  node: process.version,
  platform: `${process.platform}-${process.arch}`,
  suites,
  latency,
};

const args = new Set(process.argv.slice(2));
const pct = (n) => `${(n * 100).toFixed(1)}%`;

function formatMarkdown(r) {
  const lines = [
    '# AgentWall Benchmark Results',
    '',
    `Measured on **${r.platform}** (Node \`${r.node}\`) at \`${r.generatedAt}\`.`,
    'Reproduce with `npm run bench`.',
    '',
    '## Detection & Redaction Accuracy',
    '',
    '| Suite | Samples | TP | FP | TN | FN | Precision | Recall | F1 | Accuracy |',
    '| --- | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: |',
  ];
  const labels = {
    toolPoisoning: 'Tool poisoning (`high`)',
    promptInjection: 'Prompt injection (`>= 0.7`)',
    secretRedaction: 'Secret redaction',
    piiRedaction: 'PII redaction',
  };
  for (const [k, s] of Object.entries(r.suites)) {
    lines.push(`| ${labels[k]} | ${s.total} | ${s.tp} | ${s.fp} | ${s.tn} | ${s.fn} | ${pct(s.precision)} | ${pct(s.recall)} | ${pct(s.f1)} | ${pct(s.accuracy)} |`);
  }
  lines.push(
    '',
    '## Per-Message Latency Overhead',
    '',
    '| Operation | Iterations | Mean (ms) | p50 (ms) | p95 (ms) | p99 (ms) |',
    '| --- | ---: | ---: | ---: | ---: | ---: |',
  );
  for (const l of r.latency) {
    lines.push(`| ${l.name} | ${l.iterations} | ${l.meanMs.toFixed(4)} | ${l.p50Ms.toFixed(4)} | ${l.p95Ms.toFixed(4)} | ${l.p99Ms.toFixed(4)} |`);
  }
  return lines.join('\n') + '\n';
}

if (args.has('--write-report')) {
  writeFileSync(resolve(here, 'results.md'), formatMarkdown(results));
}

if (args.has('--json')) {
  process.stdout.write(JSON.stringify(results, null, 2) + '\n');
} else {
  process.stdout.write(formatMarkdown(results));
  for (const [name, s] of Object.entries(suites)) {
    if (s.errors.length) {
      process.stdout.write(`\n${name} errors: ${s.errors.map((e) => `${e.id}(${e.type}:${e.category})`).join(', ')}\n`);
    }
  }
}

if (args.has('--check')) {
  for (const [name, s] of Object.entries(suites)) {
    if (s.f1 < 0.9) {
      process.stderr.write(`benchmark check failed: ${name} F1 ${s.f1} < 0.90\n`);
      process.exit(1);
    }
  }
}
