import { readFileSync } from 'node:fs';
import { dirname, resolve } from 'node:path';
import { parseDocument } from 'yaml';
import { z } from 'zod';
import { expandHome } from '../policy/paths.js';

const StdioUpstreamSchema = z.strictObject({
  type: z.literal('stdio').default('stdio'),
  command: z.string().min(1),
  args: z.array(z.string()).default([]),
  env: z.record(z.string(), z.string()).default({}),
  cwd: z.string().optional(),
});

const HttpUpstreamSchema = z.strictObject({
  type: z.literal('http'),
  url: z.string().url(),
  headers: z.record(z.string(), z.string()).default({}),
});

const UpstreamSchema = z.union([HttpUpstreamSchema, StdioUpstreamSchema]);

export const ServerConfigSchema = z.strictObject({
  version: z.literal(1),
  listen: z.strictObject({
    host: z.string().default('127.0.0.1'),
    port: z.number().int().min(0).max(65535).default(8787),
  }).default({ host: '127.0.0.1', port: 8787 }),
  auth: z.strictObject({
    bearer_token: z.string().min(1).optional(),
  }).default({}),
  policy: z.string().optional(),
  database: z.strictObject({
    sqlite: z.string().optional(),
    postgres: z.string().optional(),
  }).default({}),
  dashboard: z.strictObject({
    enabled: z.boolean().default(true),
  }).default({ enabled: true }),
  upstreams: z.record(z.string().regex(/^[A-Za-z0-9._-]+$/, 'upstream name must contain only letters, numbers, ".", "_", or "-"'), UpstreamSchema),
});

export type StdioUpstreamConfig = z.infer<typeof StdioUpstreamSchema>;
export type HttpUpstreamConfig = z.infer<typeof HttpUpstreamSchema>;
export type UpstreamConfig = z.infer<typeof UpstreamSchema>;

export interface LoadedServerConfig {
  host: string;
  port: number;
  bearerToken?: string;
  policyFile?: string;
  sqlitePath?: string;
  postgresUrl?: string;
  dashboardEnabled: boolean;
  upstreams: Record<string, UpstreamConfig>;
}

export class ServerConfigError extends Error {
  constructor(readonly issues: string[], readonly file?: string) {
    super(`invalid server config${file ? ` ${file}` : ''}:\n  - ${issues.join('\n  - ')}`);
    this.name = 'ServerConfigError';
  }
}

export function loadServerConfigFile(path: string, env: NodeJS.ProcessEnv = process.env): LoadedServerConfig {
  const file = resolve(path);
  let text: string;
  try {
    text = readFileSync(file, 'utf8');
  } catch (e) {
    throw new ServerConfigError([(e as Error).message], file);
  }
  return parseServerConfig(text, { baseDir: dirname(file), file, env });
}

export function parseServerConfig(
  text: string,
  opts: { baseDir: string; file?: string; env?: NodeJS.ProcessEnv },
): LoadedServerConfig {
  const doc = parseDocument(text, { prettyErrors: true });
  if (doc.errors.length) throw new ServerConfigError(doc.errors.map((e) => e.message.split('\n')[0]!), opts.file);

  const env = opts.env ?? process.env;
  const issues: string[] = [];
  const raw = interpolate(doc.toJS() ?? {}, env, issues);
  if (issues.length) throw new ServerConfigError(issues, opts.file);

  const parsed = ServerConfigSchema.safeParse(raw);
  if (!parsed.success) {
    throw new ServerConfigError(
      parsed.error.issues.map((i) => `${i.path.join('.') || '(top level)'}: ${i.message}`),
      opts.file,
    );
  }
  const c = parsed.data;
  if (!Object.keys(c.upstreams).length) {
    throw new ServerConfigError(['upstreams: define at least one upstream MCP server'], opts.file);
  }

  const upstreams: Record<string, UpstreamConfig> = {};
  for (const [name, u] of Object.entries(c.upstreams)) {
    if (u.type === 'stdio' && u.cwd) {
      upstreams[name] = { ...u, cwd: resolve(opts.baseDir, expandHome(u.cwd)) };
    } else {
      upstreams[name] = u;
    }
  }

  return {
    host: c.listen.host,
    port: c.listen.port,
    bearerToken: c.auth.bearer_token,
    policyFile: c.policy ? resolve(opts.baseDir, expandHome(c.policy)) : undefined,
    sqlitePath: c.database.sqlite ? resolve(opts.baseDir, expandHome(c.database.sqlite)) : undefined,
    postgresUrl: c.database.postgres,
    dashboardEnabled: c.dashboard.enabled,
    upstreams,
  };
}

function interpolate(value: unknown, env: NodeJS.ProcessEnv, issues: string[], path = ''): unknown {
  if (typeof value === 'string') {
    return value.replace(/\$\{([A-Za-z_][A-Za-z0-9_]*)\}/g, (_m, name: string) => {
      const v = env[name];
      if (v === undefined) {
        issues.push(`${path || '(value)'}: environment variable "${name}" is not set`);
        return '';
      }
      return v;
    });
  }
  if (Array.isArray(value)) return value.map((v, i) => interpolate(v, env, issues, `${path}[${i}]`));
  if (value !== null && typeof value === 'object') {
    const out: Record<string, unknown> = {};
    for (const [k, v] of Object.entries(value as Record<string, unknown>)) {
      out[k] = interpolate(v, env, issues, path ? `${path}.${k}` : k);
    }
    return out;
  }
  return value;
}
