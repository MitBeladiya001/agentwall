import { describe, expect, it } from 'vitest';
import { deriveServerName } from '../src/name.js';

describe('deriveServerName', () => {
  it.each([
    [['npx', '-y', '@modelcontextprotocol/server-filesystem', '/tmp'], 'server-filesystem'],
    [['npx', '-y', 'some-mcp@1.2.3'], 'some-mcp'],
    [['uvx', 'mcp-server-git', '--repository', '.'], 'mcp-server-git'],
    [['node', './build/index.js'], 'index'],
    [['python3', '-m', 'weather'], 'weather'],
    [['/usr/local/bin/github-mcp-server', 'stdio'], 'github-mcp-server'],
    [['npx'], 'npx'],
  ])('%j → %s', (argv, expected) => {
    const [cmd, ...args] = argv as [string, ...string[]];
    expect(deriveServerName(cmd, args)).toBe(expected);
  });
});
