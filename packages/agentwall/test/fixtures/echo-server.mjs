// A tiny MCP server used by the integration tests.
import { McpServer } from '@modelcontextprotocol/sdk/server/mcp.js';
import { StdioServerTransport } from '@modelcontextprotocol/sdk/server/stdio.js';
import { z } from 'zod';

const server = new McpServer({ name: 'echo', version: '1.0.0' });

server.registerTool('echo', { description: 'Echo the message back', inputSchema: { message: z.string() } },
  async ({ message }) => ({ content: [{ type: 'text', text: message }] }));

server.registerTool('fail', { description: 'Always fails', inputSchema: {} },
  async () => { throw new Error('boom'); });

server.registerTool('env', { description: 'Read an environment variable', inputSchema: { name: z.string() } },
  async ({ name }) => ({ content: [{ type: 'text', text: process.env[name] ?? '<unset>' }] }));

await server.connect(new StdioServerTransport());
