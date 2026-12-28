import { realpathSync } from 'node:fs';
import { homedir } from 'node:os';
import { basename, dirname, isAbsolute, join, parse, relative, resolve, sep } from 'node:path';

export const expandHome = (p: string) => (p === '~' ? homedir() : p.startsWith('~/') ? join(homedir(), p.slice(2)) : p);

/** Resolve symlinks in the longest prefix of `p` that exists; keep the rest as is. `p` must be absolute and normalized. */
function realPrefix(p: string): string {
  const rest: string[] = [];
  let cur = p;
  for (;;) {
    try {
      return join(realpathSync.native(cur), ...rest.reverse());
    } catch {
      const parent = dirname(cur);
      if (parent === cur) return p;
      rest.push(basename(cur));
      cur = parent;
    }
  }
}

/**
 * Where can this path end up? A server that normalizes paths first (as Node's path.resolve does)
 * and the kernel (which follows a symlink before applying `..`) can disagree, so return both readings.
 */
export function pathCandidates(value: string, cwd: string): string[] {
  const raw = expandHome(value);
  const lexical = realPrefix(resolve(cwd, raw));

  // Kernel order: walk segment by segment, resolving symlinks before each `..`.
  const abs = isAbsolute(raw);
  const fsRoot = parse(raw).root;
  let cur = abs ? resolve(fsRoot) : realPrefix(resolve(cwd));
  for (const seg of (abs ? raw.slice(fsRoot.length) : raw).split(/[\\/]+/)) {
    if (!seg || seg === '.') continue;
    cur = seg === '..' ? dirname(realPrefix(cur)) : join(cur, seg);
  }
  const kernel = realPrefix(cur);
  return lexical === kernel ? [lexical] : [lexical, kernel];
}

export const isInside = (root: string, p: string) => {
  const rel = relative(root, p);
  return rel === '' || (rel !== '..' && !rel.startsWith('..' + sep) && !isAbsolute(rel));
};

export const resolveRoot = (root: string, baseDir: string) => realPrefix(resolve(baseDir, expandHome(root)));
