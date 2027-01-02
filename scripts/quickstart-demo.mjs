#!/usr/bin/env node
// The `demo` service of docker-compose.quickstart.yml: calls the gateway as an
// AI agent, shows what the policy allowed and refused, and prints an admin token.
import { execFileSync } from 'node:child_process';
import { fileURLToPath } from 'node:url';

const gateway = process.env.GATEWAY_URL ?? 'http://localhost:8080';
const publicUrl = process.env.GATEWAY_PUBLIC_URL ?? 'http://localhost:8080';
const devToken = fileURLToPath(new URL('./dev-token.mjs', import.meta.url));
const token = (role) =>
  execFileSync(process.execPath, [devToken, '--role', role], { encoding: 'utf8' }).trim();
const agent = token('agent');

async function send(method, path, body) {
  return fetch(new URL(path, gateway), {
    method,
    headers: {
      authorization: `Bearer ${agent}`,
      accept: 'application/json, text/event-stream',
      ...(body && { 'content-type': 'application/json' }),
    },
    body: body && JSON.stringify(body),
  });
}

async function request(method, path, expected) {
  const { status } = await send(method, path);
  return { call: `${method} ${path}`, expected, allowed: status < 400, detail: `HTTP ${status}` };
}

async function tool(name, args, expected) {
  const response = await send('POST', '/mcp', {
    jsonrpc: '2.0',
    id: 1,
    method: 'tools/call',
    params: { name, arguments: args },
  });
  const answer = await response.json();
  return {
    call: `MCP tool ${name}`,
    expected,
    allowed: response.ok && !answer.error && !answer.result?.isError,
    detail: answer.error ? `MCP error ${answer.error.code}` : `HTTP ${response.status}`,
  };
}

const results = [
  await request('GET', '/orders/1042', true),
  await request('DELETE', '/orders/1042', false),
  await tool('lookup_order', { order_id: '1042' }, true),
  await tool('refund_order', { order_id: '1042', amount_cents: 4200 }, false),
];

console.log('\nCalls made with the "agent" role:\n');
for (const { call, allowed, detail } of results) {
  console.log(`  ${allowed ? 'allowed' : 'blocked'}  ${call.padEnd(24)} ${detail}`);
}
const surprise = results.find(({ allowed, expected }) => allowed !== expected);
if (surprise) {
  console.log(`\nThe sample policy decides "${surprise.call}" the other way. If you have edited the policy, that is why.`);
  process.exitCode = 1;
}
console.log(`
Open ${publicUrl}/admin and paste this token. It is an admin for eight hours:

${token('admin')}
`);
