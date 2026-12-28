import { unwatchFile, watchFile, type Stats } from 'node:fs';
import { loadPolicyFile, type CompiledPolicy } from './load.js';

/**
 * Reload the policy whenever the file changes. A broken edit keeps the last good policy, so a typo
 * never opens the gates. Polls (fs.watchFile) because editors often replace the file, which fs.watch misses.
 */
export function watchPolicy(
  file: string,
  onChange: (p: CompiledPolicy) => void,
  log: (m: string) => void,
  opts: { cwd?: string; intervalMs?: number } = {},
): () => void {
  const listener = (curr: Stats, prev: Stats) => {
    if (curr.mtimeMs === prev.mtimeMs && curr.size === prev.size) return;
    if (curr.nlink === 0) return log(`policy file ${file} was removed; keeping the last policy`);
    try {
      onChange(loadPolicyFile(file, opts.cwd));
      log(`policy reloaded from ${file}`);
    } catch (e) {
      log(`${(e as Error).message}\nkeeping the previous policy`);
    }
  };
  watchFile(file, { interval: opts.intervalMs ?? 500, persistent: false }, listener);
  return () => unwatchFile(file, listener);
}
