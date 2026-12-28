import { basename } from 'node:path';

const RUNNERS = new Set(['npx', 'bunx', 'pnpx', 'uvx', 'uv', 'node', 'bun', 'deno', 'python', 'python3', 'pnpm', 'yarn', 'docker']);
const SUBCOMMANDS = new Set(['run', 'dlx', 'exec', 'x']);

/** A readable server name from the upstream command, e.g. `npx -y @modelcontextprotocol/server-filesystem /tmp` → `server-filesystem`. */
export function deriveServerName(command: string, args: string[]): string {
  const cmd = stripExt(basename(command));
  if (!RUNNERS.has(cmd)) return cmd;
  const target = args.find((a) => !a.startsWith('-') && !SUBCOMMANDS.has(a));
  if (!target) return cmd;
  const last = target.replace(/@[^/@]+$/, '').split(/[\\/]/).filter(Boolean).pop() ?? target;
  return stripExt(last) || cmd;
}

const stripExt = (s: string) => s.replace(/\.(m?[jt]s|cjs|py|exe|cmd)$/i, '');
