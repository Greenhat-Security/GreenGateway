#!/usr/bin/env node
// Print a bearer token for the local development stack (docker-compose.dev.yml).
// It is signed with the key scripts/init-dev-jwks.mjs generated on this machine,
// so no gateway but that stack accepts it.
import { randomUUID, sign } from 'node:crypto';
import { readFile } from 'node:fs/promises';
import { parseArgs } from 'node:util';

const USAGE = `Usage: node scripts/dev-token.mjs [--role ROLE] [--user NAME] [--url URL] [--hours N]

Prints a token for the local development stack: paste it into the admin UI, or
send it as "Authorization: Bearer <token>". Run scripts/init-dev-jwks.mjs first.

  --role   A role in the policy the stack runs (dev/quickstart/policy.json or
           dev/policy.json), or one you added to it. Default: admin
           admin: everything. auditor: reads every admin page, changes nothing.
           approver: auditor, and may approve another person's policy change.
           agent: calls tools on the MCP endpoint (quick start only).
           reader: signs in, holds no permission (dev/policy.json only).
  --user   Who the token names, to sign in as a second person. Default: <role>-dev-user
  --url    The gateway's public address, when it is not http://localhost:8080.
           The MCP endpoint accepts only a token made out to <url>/mcp.
           Default: the GATEWAY_PUBLIC_URL environment variable, else http://localhost:8080
  --hours  Hours until the token expires, 1 to 24. Default: 8`;

function fail(message) {
  console.error(message);
  process.exit(1);
}

let options;
try {
  options = parseArgs({
    options: {
      role: { type: 'string', default: 'admin' },
      user: { type: 'string' },
      url: { type: 'string' },
      hours: { type: 'string', default: '8' },
      help: { type: 'boolean', short: 'h', default: false },
    },
  }).values;
} catch (error) {
  fail(`${error.message}\n\n${USAGE}`);
}
if (options.help) {
  console.log(USAGE);
  process.exit(0);
}
const hours = Number(options.hours);
if (!Number.isInteger(hours) || hours < 1 || hours > 24) fail('--hours must be a whole number from 1 to 24.');
if (!/^[A-Za-z0-9][A-Za-z0-9._:-]{0,63}$/.test(options.role)) {
  fail('--role must be 1 to 64 letters, digits, dots, colons, dashes or underscores.');
}
let publicUrl;
try {
  publicUrl = new URL(options.url ?? process.env.GATEWAY_PUBLIC_URL ?? 'http://localhost:8080');
} catch {
  fail('--url must be an address such as http://localhost:8080.');
}
if (!['http:', 'https:'].includes(publicUrl.protocol)) fail('--url must start with http:// or https://.');
if (options.user !== undefined && !/^[A-Za-z0-9][A-Za-z0-9._-]{0,63}$/.test(options.user)) {
  fail('--user must be 1 to 64 letters, digits, dots, dashes or underscores.');
}

const key = await readFile(new URL('../dev/jwks/generated/dev-signing-key.pem', import.meta.url)).catch(() =>
  fail('No development signing key yet. Run: node scripts/init-dev-jwks.mjs'));

const now = Math.floor(Date.now() / 1000);
const subject = options.user ?? `${options.role}-dev-user`;
const encode = (value) => Buffer.from(JSON.stringify(value)).toString('base64url');
const input = [
  encode({ alg: 'RS256', typ: 'JWT', kid: 'greengateway-dev-jwks-2026-07-03' }),
  encode({
    iss: 'https://greengateway.dev.local',
    // JWT_AUDIENCE for the API, and the MCP endpoint's own identifier: with
    // GATEWAY_PUBLIC_URL set, /mcp accepts only a token that names it.
    aud: ['greengateway-dev', `${publicUrl.origin}/mcp`],
    sub: subject,
    email: `${subject}@greengateway.dev.local`,
    iat: now,
    exp: now + hours * 3600,
    jti: randomUUID(),
    roles: [options.role],
  }),
].join('.');
console.log(`${input}.${sign('RSA-SHA256', Buffer.from(input), key).toString('base64url')}`);
