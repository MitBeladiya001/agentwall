import { afterAll, beforeAll, describe, expect, it } from 'vitest';
import { mkdirSync, mkdtempSync, rmSync, symlinkSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { PolicyError, parsePolicy } from '../src/policy/load.js';
import { PolicyEngine } from '../src/policy/engine.js';
import { parseDuration } from '../src/policy/schema.js';

let root: string;
let project: string;
beforeAll(() => {
  root = mkdtempSync(join(tmpdir(), 'agentwall-policy-'));
  project = join(root, 'project');
  mkdirSync(join(project, 'src'), { recursive: true });
  writeFileSync(join(project, 'src', 'a.ts'), '');
  writeFileSync(join(root, 'secret.txt'), '');
  symlinkSync(join(root, 'secret.txt'), join(project, 'link-to-secret'));
  symlinkSync(root, join(project, 'link-to-root'));
});
afterAll(() => rmSync(root, { recursive: true, force: true }));

const engine = (yaml: string, now?: () => number) =>
  new PolicyEngine(parsePolicy(yaml, { baseDir: root, cwd: root }), { now });
const call = (tool: string, args: Record<string, unknown> = {}, server = 'fs') => ({ server, tool, args });

describe('parsePolicy', () => {
  it('accepts a minimal policy and fills in defaults', () => {
    const p = parsePolicy('version: 1', { baseDir: root });
    expect(p.default).toBe('allow');
    expect(p.rules).toEqual([]);
    expect(p.approval.timeoutMs).toBe(120_000);
    expect(p.hideDeniedTools).toBe(true);
  });

  it('reports every problem with its location', () => {
    const bad = `
version: 1
default: maybe
rules:
  - tool: x
    action: explode
  - tool: y
    action: deny
    when:
      path: { regex: "([" }
limits:
  - tool: z
    max: 0
    per: soon
`;
    let err: PolicyError | undefined;
    try { parsePolicy(bad, { baseDir: root }); } catch (e) { err = e as PolicyError; }
    expect(err).toBeInstanceOf(PolicyError);
    const text = err!.issues.join('\n');
    expect(text).toMatch(/default/);
    expect(text).toMatch(/rules\.0\.action/);
    expect(text).toMatch(/rules\.1\.when\.path\.regex/);
    expect(text).toMatch(/limits\.0\.max/);
    expect(text).toMatch(/limits\.0\.per/);
  });

  it('rejects unknown keys and operators, so typos do not silently weaken a policy', () => {
    expect(() => parsePolicy('version: 1\nrulez: []', { baseDir: root })).toThrow(PolicyError);
    expect(() => parsePolicy('version: 1\nrules:\n  - tool: x\n    action: deny\n    when: { path: { globb: "*" } }', { baseDir: root }))
      .toThrow(/globb/);
  });

  it('rejects invalid YAML and wrong versions', () => {
    expect(() => parsePolicy('rules: [', { baseDir: root })).toThrow(PolicyError);
    expect(() => parsePolicy('version: 2', { baseDir: root })).toThrow(/version/);
  });
});

describe('parseDuration', () => {
  it.each([['500ms', 500], ['30s', 30_000], ['2m', 120_000], ['1h', 3_600_000], [45, 45_000]])('%s', (v, ms) => {
    expect(parseDuration(v)).toBe(ms);
  });
  it('rejects junk', () => expect(() => parseDuration('soon')).toThrow());
});

describe('rule matching', () => {
  it('uses the first matching rule, in order, then the default', () => {
    const e = engine(`
version: 1
default: deny
rules:
  - name: reads
    tool: read_*
    action: allow
  - tool: read_secret
    action: deny
  - tool: [write_file, edit_file]
    action: approve
`);
    expect(e.evaluate(call('read_secret'))).toMatchObject({ action: 'allow', rule: 'reads' });
    expect(e.evaluate(call('edit_file'))).toMatchObject({ action: 'approve', rule: 'rule #3' });
    expect(e.evaluate(call('delete_file'))).toMatchObject({ action: 'deny', rule: 'default' });
  });

  it('matches server names with globs and defaults the server to any', () => {
    const e = engine(`
version: 1
rules:
  - server: "github*"
    tool: "*"
    action: deny
    reason: no GitHub today
`);
    expect(e.evaluate(call('create_issue', {}, 'github-mcp'))).toMatchObject({ action: 'deny', reason: 'no GitHub today' });
    expect(e.evaluate(call('create_issue', {}, 'fs'))).toMatchObject({ action: 'allow' });
  });
});

describe('conditions', () => {
  const one = (when: string, action = 'allow') => engine(`
version: 1
default: deny
rules:
  - tool: t
    action: ${action}
    when:
${when.trim().split('\n').map((l) => '      ' + l).join('\n')}
`);
  const decide = (e: PolicyEngine, args: Record<string, unknown>) => e.evaluate(call('t', args)).action;

  it('within: allows paths inside the root, relative to the policy file', () => {
    const e = one('path: { within: ./project }');
    expect(decide(e, { path: join(project, 'src/a.ts') })).toBe('allow');
    expect(decide(e, { path: join(project, 'src/new-file.ts') })).toBe('allow'); // does not exist yet
    expect(decide(e, { path: 'project/src/a.ts' })).toBe('allow'); // relative to cwd
    expect(decide(e, { path: join(root, 'secret.txt') })).toBe('deny');
  });

  it('within: is not fooled by ../ traversal, symlinks, or sibling prefixes', () => {
    const e = one('path: { within: ./project }');
    expect(decide(e, { path: join(project, '../secret.txt') })).toBe('deny');
    expect(decide(e, { path: join(project, 'src/../../secret.txt') })).toBe('deny');
    expect(decide(e, { path: join(project, 'link-to-secret') })).toBe('deny');
    expect(decide(e, { path: join(project, 'link-to-root/secret.txt') })).toBe('deny');
    expect(decide(e, { path: join(project, 'link-to-root/new.txt') })).toBe('deny');
    expect(decide(e, { path: project + '-evil/x' })).toBe('deny');
    // Lexically this is project/secret.txt, but the kernel follows the symlink first: root/../secret.txt.
    expect(decide(e, { path: `${project}/link-to-root/../secret.txt` })).toBe('deny');
    expect(decide(e, { path: `${project}/src/./a.ts` })).toBe('allow');
  });

  it('not_within', () => {
    const e = one('path: { not_within: [./project/src, /etc] }');
    expect(decide(e, { path: join(project, 'README.md') })).toBe('allow');
    expect(decide(e, { path: '/etc/passwd' })).toBe('deny');
  });

  it('glob and not_glob match strings (dotfiles included)', () => {
    const e = one('url: { glob: "https://api.github.com/**", not_glob: "**/.env*" }');
    expect(decide(e, { url: 'https://api.github.com/repos/x' })).toBe('allow');
    expect(decide(e, { url: 'https://api.github.com/.env.local' })).toBe('deny');
    expect(decide(e, { url: 'https://evil.example/x' })).toBe('deny');
  });

  it('regex, not_regex, equals, in, max_length, exists', () => {
    expect(decide(one('q: { regex: "^SELECT\\\\b", not_regex: "(?i)\\\\b(drop|delete)\\\\b" }'), { q: 'SELECT 1' })).toBe('allow');
    expect(decide(one('q: { regex: "^SELECT\\\\b", not_regex: "(?i)\\\\b(drop|delete)\\\\b" }'), { q: 'SELECT 1; DROP TABLE x' })).toBe('deny');
    expect(decide(one('mode: { equals: read }'), { mode: 'read' })).toBe('allow');
    expect(decide(one('mode: { in: [read, list] }'), { mode: 'write' })).toBe('deny');
    expect(decide(one('content: { max_length: 5 }'), { content: '12345' })).toBe('allow');
    expect(decide(one('content: { max_length: 5 }'), { content: '123456' })).toBe('deny');
    expect(decide(one('force: { exists: false }'), {})).toBe('allow');
    expect(decide(one('force: { exists: false }'), { force: true })).toBe('deny');
  });

  it('reads nested values with dotted paths', () => {
    const e = one('options.recursive: { equals: false }');
    expect(decide(e, { options: { recursive: false } })).toBe('allow');
    expect(decide(e, { options: { recursive: true } })).toBe('deny');
  });

  it('schema validates any value, $args is the whole arguments object', () => {
    const e = one(`$args:
  schema:
    type: object
    additionalProperties: false
    properties: { n: { type: integer, maximum: 10 } }`);
    expect(decide(e, { n: 3 })).toBe('allow');
    expect(decide(e, { n: 30 })).toBe('deny');
    expect(decide(e, { n: 3, extra: 1 })).toBe('deny');
  });

  it('a missing value never satisfies a condition', () => {
    expect(decide(one('path: { within: ./project }'), {})).toBe('deny');
    // ...so a deny rule about a missing value does not fire either
    const e = engine(`
version: 1
rules:
  - tool: t
    action: deny
    when: { path: { within: ./project } }
`);
    expect(decide(e, {})).toBe('allow');
  });

  it('list values: an allow rule needs every item to pass, a deny rule fires on any item', () => {
    const allow = one('paths: { within: ./project }');
    expect(decide(allow, { paths: [join(project, 'a'), join(project, 'b')] })).toBe('allow');
    expect(decide(allow, { paths: [join(project, 'a'), '/etc/passwd'] })).toBe('deny');

    const deny = engine(`
version: 1
rules:
  - tool: t
    action: deny
    when: { paths: { glob: "**/.env" } }
`);
    expect(decide(deny, { paths: ['/x/a.ts', '/x/.env'] })).toBe('deny');
    expect(decide(deny, { paths: ['/x/a.ts', '/x/b.ts'] })).toBe('allow');
  });

  it('a|b keys check every one of those arguments that is present', () => {
    const deny = engine(`
version: 1
rules:
  - tool: "*"
    action: deny
    when: { "path|paths|source|destination": { glob: "**/.env" } }
`);
    expect(decide(deny, { source: '/x/a', destination: '/x/.env' })).toBe('deny');
    expect(decide(deny, { paths: ['/x/a', '/x/.env'] })).toBe('deny');
    expect(decide(deny, { path: '/x/a' })).toBe('allow');
    expect(decide(deny, {})).toBe('allow');

    const allow = one('"source|destination": { within: ./project }');
    expect(decide(allow, { source: join(project, 'a'), destination: join(project, 'b') })).toBe('allow');
    expect(decide(allow, { source: join(project, 'a'), destination: '/tmp/b' })).toBe('deny');
    expect(decide(allow, {})).toBe('deny');
  });

  it('values that are not strings do not match string operators', () => {
    expect(decide(one('path: { within: ./project }'), { path: 42 })).toBe('deny');
    expect(decide(one('path: { glob: "*" }'), { path: { a: 1 } })).toBe('deny');
  });
});

describe('hidden tools', () => {
  it('hides tools that are always denied and keeps ones that depend on arguments', () => {
    const e = engine(`
version: 1
default: allow
rules:
  - tool: read_file
    action: allow
    when: { path: { within: ./project } }
  - tool: [delete_*, read_file]
    action: deny
  - tool: write_file
    action: approve
`);
    expect(e.isHidden('fs', 'delete_file')).toBe(true);
    expect(e.isHidden('fs', 'read_file')).toBe(false);
    expect(e.isHidden('fs', 'write_file')).toBe(false);
    expect(e.isHidden('fs', 'list_directory')).toBe(false);
  });

  it('hides everything not allowed when the default is deny, unless turned off', () => {
    const yaml = (hide: boolean) => `
version: 1
default: deny
hide_denied_tools: ${hide}
rules:
  - { tool: read_file, action: allow }
`;
    expect(engine(yaml(true)).isHidden('fs', 'write_file')).toBe(true);
    expect(engine(yaml(true)).isHidden('fs', 'read_file')).toBe(false);
    expect(engine(yaml(false)).isHidden('fs', 'write_file')).toBe(false);
  });
});

describe('rate limits', () => {
  it('allows max calls per sliding window and says when to retry', () => {
    let t = 0;
    const e = engine(`
version: 1
limits:
  - name: writes
    tool: [write_file, edit_file]
    max: 2
    per: 10s
`, () => t);
    expect(e.take(call('write_file')).ok).toBe(true);
    t = 4000;
    expect(e.take(call('edit_file')).ok).toBe(true);
    t = 5000;
    expect(e.take(call('read_file')).ok).toBe(true); // not limited
    const refused = e.take(call('write_file'));
    expect(refused).toEqual({ ok: false, limit: 'writes', retryAfterMs: 5000 });
    t = 10_001;
    expect(e.take(call('write_file')).ok).toBe(true); // the first call has left the window
  });

  it('does not use up any limit when one of several is exceeded', () => {
    let t = 0;
    const e = engine(`
version: 1
limits:
  - { name: all, tool: "*", max: 10, per: 1m }
  - { name: writes, tool: write_file, max: 1, per: 1m }
`, () => t);
    expect(e.take(call('write_file')).ok).toBe(true);
    for (let i = 0; i < 5; i++) expect(e.take(call('write_file')).ok).toBe(false);
    for (let i = 0; i < 9; i++) expect(e.take(call('read_file')).ok).toBe(true);
    expect(e.take(call('read_file'))).toMatchObject({ ok: false, limit: 'all' });
  });
});
