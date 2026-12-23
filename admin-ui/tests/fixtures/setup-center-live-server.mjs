// A real standalone gateway in ledger mode for the Setup Center live spec
// (tests/setup-center-live.spec.ts): `ggctl` writes, pins and seeds the
// bundle, the gateway serves the ledger's newest revision and its embedded
// admin UI, and POST /__fixture/restart stops and starts it as an operator
// would. Bearer JWTs come from a disposable JWKS. Everything is generated for
// the run under a temporary directory and deleted on exit; the values are
// low-entropy fakes.
import { chmodSync, cpSync, mkdirSync, mkdtempSync, realpathSync, rmSync, writeFileSync } from 'node:fs';
import { createServer } from 'node:http';
import { tmpdir } from 'node:os';
import path from 'node:path';
import { fileURLToPath } from 'node:url';
import { generateKeyPairSync, sign } from 'node:crypto';
import { spawn } from 'node:child_process';

const HOST = '127.0.0.1';
const FIXTURE_PORT = 43241;
const GATEWAY_PORT = 43242;
const KEY_ID = 'setup-center-live-jwt';
const RUNTIME_PREFIX = 'greengateway-setup-center-live-';
const READY_TIMEOUT_MS = 30_000;
const EXIT_TIMEOUT_MS = 10_000;

const workspaceRoot = path.resolve(path.dirname(fileURLToPath(import.meta.url)), '..', '..', '..');
const runtimeRoot = mkdtempSync(path.join(realpathSync(tmpdir()), RUNTIME_PREFIX));
const stateRoot = path.join(runtimeRoot, 'state');
const bundles = Object.fromEntries(
  ['seed', 'live', 'restart', 'lockout', 'unpinned'].map((name) => [name, path.join(runtimeRoot, name)]),
);

const { privateKey, publicKey } = generateKeyPairSync('rsa', { modulusLength: 2048 });
const jwks = {
  keys: [{ ...publicKey.export({ format: 'jwk' }), alg: 'RS256', kid: KEY_ID, use: 'sig' }],
};
const tokens = {
  operator: signedToken('setup-operator', ['setup-operator']),
  reader: signedToken('setup-reader', ['setup-reader']),
};

let gateway;
let gatewayOutput = '';
let ready = false;
let shuttingDown = false;

const server = createServer(async (request, response) => {
  const route = `${request.method} ${new URL(request.url ?? '/', `http://${HOST}`).pathname}`;
  try {
    if (route === 'GET /jwks.json') return json(response, 200, jwks);
    if (route === 'GET /__fixture/ready') return json(response, ready ? 200 : 503, { ready });
    if (route === 'GET /__fixture/run') return json(response, 200, { bundles, tokens, ggctl: binary('ggctl'), scratch: runtimeRoot });
    if (route === 'POST /__fixture/restart') {
      await stopGateway();
      await startGateway();
      return json(response, 200, { restarted: true });
    }
    return json(response, 404, { error: 'not_found' });
  } catch (error) {
    console.error(`[setup-center-fixture] ${route} failed: ${safeError(error)}`);
    return json(response, 500, { error: 'fixture_failed' });
  }
});

for (const signal of ['SIGINT', 'SIGTERM']) process.on(signal, () => void shutdown(0));
for (const failure of ['uncaughtException', 'unhandledRejection']) process.on(failure, fail);
server.on('error', fail);
server.listen(FIXTURE_PORT, HOST, () => {
  prepare().catch(fail);
});

async function prepare() {
  chmodSync(runtimeRoot, 0o700);
  mkdirSync(stateRoot, { mode: 0o700 });
  await run(process.platform === 'win32' ? 'cargo.exe' : 'cargo', ['build', '-p', 'gateway', '-p', 'ggctl']);
  const ggctl = (...arguments_) => run(binary('ggctl'), arguments_);

  await ggctl('init', '--profile', 'development', '--output', bundles.seed);
  writeFileSync(path.join(bundles.seed, 'deployment.yaml'), deployment());
  writeFileSync(path.join(bundles.seed, 'policy.json'), policy());
  await ggctl('pin', bundles.seed);
  await ggctl('ledger', 'seed', bundles.seed, '--state-dir', stateRoot);

  // A policy change alone can take effect while the gateway runs.
  variant('live', 'policy.json', policy({ rules: [{ id: 'orders', methods: ['GET'], path: '/orders', action: 'allow' }] }));
  // A setting can not.
  variant('restart', 'deployment.yaml', deployment('  rate_limits:\n    max_buckets: 5000\n'));
  // Nobody could change the policy or the configuration again.
  variant('lockout', 'policy.json', policy({ roles: {} }));
  await Promise.all(['live', 'restart', 'lockout'].map((name) => ggctl('pin', bundles[name])));
  // Changed after it was pinned.
  variant('unpinned', 'policy.json', policy({ id: 'changed-after-pinning' }));

  await startGateway();
  ready = true;
}

function variant(name, file, contents) {
  cpSync(bundles.seed, bundles[name], { recursive: true });
  writeFileSync(path.join(bundles[name], file), contents);
}

function deployment(extra = '') {
  return `apiVersion: greengateway.dev/v1alpha1
kind: GatewayDeployment
spec:
  profile: development
  listeners:
    public:
      address: "${HOST}:${GATEWAY_PORT}"
  authentication:
    providers:
      - name: setup-center-jwt
        type: jwt
        audience: greengateway
        jwks_url: http://${HOST}:${FIXTURE_PORT}/jwks.json
        roles_claim: roles
        require_jti: false
  egress:
    allowed_hosts: ["${HOST}"]
    deny_private_addresses: false
  shutdown:
    drain_delay_ms: 0
    timeout_ms: 1000
  state:
    backend: sqlite
    stores: [audit]
${extra}`;
}

function policy(changes = {}) {
  const read = ['admin:config:read', 'admin:config:validate', 'admin:policy:read', 'admin:tools:read'];
  const route = (methods, path_prefix, permission) => ({ methods, path_prefix, permission });
  return JSON.stringify(
    {
      schema_version: '0.1.0',
      id: 'setup-center-live',
      default_action: 'deny',
      enforcement_mode: 'enforce',
      roles: {
        'setup-operator': {
          permissions: [...read, 'admin:config:write', 'admin:config:export', 'admin:policy:write', 'admin:tools:write'],
        },
        'setup-reader': { permissions: ['admin:config:read'] },
      },
      routes: [
        route(['GET', 'POST'], '/v1/admin/config', 'admin:config:read'),
        route(['GET'], '/v1/admin/setup', 'admin:config:read'),
        route(['GET'], '/v1/admin/policy', 'admin:policy:read'),
        route(['PUT', 'POST', 'PATCH', 'DELETE'], '/v1/admin/policy', 'admin:policy:write'),
      ],
      ...changes,
    },
    null,
    2,
  );
}

async function startGateway() {
  gatewayOutput = '';
  const child = spawn(binary('gateway'), [], {
    cwd: runtimeRoot,
    env: { ...hostEnvironment(), GATEWAY_CONFIG_SOURCE: 'ledger', GATEWAY_STATE_DIR: stateRoot, RUST_LOG: 'warn' },
    stdio: ['ignore', 'pipe', 'pipe'],
    windowsHide: true,
  });
  gateway = child;
  const remember = (chunk) => {
    gatewayOutput = `${gatewayOutput}${chunk.toString('utf8')}`.slice(-8_192);
  };
  child.stdout.on('data', remember);
  child.stderr.on('data', remember);
  child.on('error', fail);
  const deadline = Date.now() + READY_TIMEOUT_MS;
  while (!(await answersReady())) {
    if (exited(child)) throw new Error(`the gateway exited: ${gatewayOutput}`);
    if (Date.now() > deadline) throw new Error(`the gateway did not become ready: ${gatewayOutput}`);
    await delay(100);
  }
}

async function stopGateway() {
  const child = gateway;
  if (!child || exited(child)) return;
  const gone = new Promise((resolve) => child.once('exit', resolve));
  child.kill();
  await Promise.race([gone, delay(EXIT_TIMEOUT_MS)]);
  if (!exited(child)) {
    child.kill('SIGKILL');
    await gone;
  }
}

async function answersReady() {
  try {
    return (await fetch(`http://${HOST}:${GATEWAY_PORT}/readyz`)).ok;
  } catch {
    return false;
  }
}

function binary(name) {
  const configured = process.env.CARGO_TARGET_DIR;
  const target = configured ? path.resolve(workspaceRoot, configured) : path.join(workspaceRoot, 'target');
  return path.join(target, 'debug', process.platform === 'win32' ? `${name}.exe` : name);
}

function hostEnvironment() {
  const kept = ['PATH', 'Path', 'PATHEXT', 'SYSTEMROOT', 'SystemRoot', 'WINDIR', 'TEMP', 'TMP', 'TMPDIR', 'HOME', 'USERPROFILE'];
  return Object.fromEntries(kept.filter((name) => process.env[name] !== undefined).map((name) => [name, process.env[name]]));
}

function run(command, arguments_) {
  return new Promise((resolve, reject) => {
    const child = spawn(command, arguments_, { cwd: workspaceRoot, stdio: 'inherit', windowsHide: true });
    child.on('error', reject);
    child.on('exit', (code, signalName) =>
      code === 0 ? resolve() : reject(new Error(`${command} exited with ${code ?? signalName}`)),
    );
  });
}

function signedToken(subject, roles) {
  const now = Math.floor(Date.now() / 1000);
  const encode = (value) => Buffer.from(JSON.stringify(value)).toString('base64url');
  const signed = `${encode({ alg: 'RS256', kid: KEY_ID, typ: 'JWT' })}.${encode({
    sub: subject,
    aud: 'greengateway',
    email: `${subject}@example.test`,
    roles,
    iat: now,
    exp: now + 3_600,
  })}`;
  return `${signed}.${sign('RSA-SHA256', Buffer.from(signed), privateKey).toString('base64url')}`;
}

function json(response, status, body) {
  response.writeHead(status, { 'Cache-Control': 'no-store', 'Content-Type': 'application/json' });
  response.end(JSON.stringify(body));
}

function exited(child) {
  return child.exitCode !== null || child.signalCode !== null;
}

function delay(milliseconds) {
  return new Promise((resolve) => setTimeout(resolve, milliseconds));
}

function fail(error) {
  console.error(`[setup-center-fixture] ${safeError(error)}`);
  void shutdown(1);
}

async function shutdown(exitCode) {
  if (shuttingDown) return;
  shuttingDown = true;
  await stopGateway();
  server.closeAllConnections();
  rmSync(runtimeRoot, { force: true, recursive: true });
  process.exit(exitCode);
}

function safeError(error) {
  return error instanceof Error ? error.message : String(error);
}
