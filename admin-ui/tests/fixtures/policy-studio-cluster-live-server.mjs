// Two real cluster-mode gateways for the cluster Policy Studio live-backend
// spec (tests/policy-studio-cluster-live.spec.ts, #243 item 22): replicas `a`
// and `b` share one PostgreSQL database, one deployment and one static
// configuration, and each serves its own embedded admin UI and admin API.
// Bearer JWTs come from a disposable JWKS, a local upstream records retained
// traffic, and POLICY_TESTS_REQUIRED=true holds every publication to the
// stored suite.
//
// The database is a throwaway container of the PostgreSQL image the
// repository already pins (the `db` service of
// docs/deployment/docker-compose.ha.yml, digest-checked), started with Docker
// as the postgres-foundation-tls CI job does and removed on exit, so every
// run starts from an empty database. The deployment is initialized the way an
// operator initializes one: `gateway migrate up`, then
// `gateway import-standalone --apply` from a standalone environment that
// names only the policy file. There is no skip path: without a working
// Docker the fixture fails, and with it every spec of the config, because a
// skipped live test would pass the evidence check unseen.
//
// Everything else is generated for the run under a temporary directory and
// deleted on exit. Values are low-entropy fakes; the database role uses trust
// authentication on a loopback-only port, so no password exists.
//
// Everything Docker, the gateway commands and both replicas write is also
// kept, in full and prefixed with its source, in
// admin-ui/test-results/policy-studio-cluster-live-gateway.log, which CI's
// admin-ui-test-diagnostics artifact uploads when the live step fails (see
// policy-studio-live-server.mjs). Neither the gateway's log lines nor its
// audit events carry a bearer token or key material.
import {
  appendFileSync,
  chmodSync,
  mkdirSync,
  mkdtempSync,
  readFileSync,
  realpathSync,
  rmSync,
  writeFileSync,
} from 'node:fs';
import { createServer, request as httpRequest } from 'node:http';
import { tmpdir } from 'node:os';
import path from 'node:path';
import { fileURLToPath } from 'node:url';
import { generateKeyPairSync, randomBytes, randomUUID, sign } from 'node:crypto';
import { spawn } from 'node:child_process';

const HOST = '127.0.0.1';
const FIXTURE_PORT = 43231;
const DATABASE_PORT = 43234;
const REPLICAS = [
  { name: 'a', port: 43232 },
  { name: 'b', port: 43233 },
];
const KEY_ID = 'policy-studio-cluster-live-jwt';
const DEPLOYMENT_ID = 'policy-studio-cluster-live';
const DATABASE_ROLE = 'greengateway_ci';
const DATABASE_NAME = 'greengateway_ci';
const CONTAINER_LABEL = 'greengateway.test=policy-studio-cluster-live';
// A tag pinned to a SHA-256 digest, nothing else.
const PINNED_IMAGE = /^postgres:[^@]+@sha256:[0-9a-f]{64}$/;
const PULL_ATTEMPTS = 3;
const PULL_RETRY_DELAYS_MS = [5_000, 15_000];
const DATABASE_READY_TIMEOUT_MS = 60_000;
const DATABASE_READY_POLL_MS = 500;
const REPLICA_PROBE_TIMEOUT_MS = 2_000;
// Each attempt is bounded in time as well as in number: a stalled pull or a
// hung `docker exec` is killed, so the retry and the deadline above apply.
const PULL_ATTEMPT_TIMEOUT_MS = 120_000;
const READY_PROBE_TIMEOUT_MS = 5_000;
const DOCKER_COMMAND_TIMEOUT_MS = 30_000;
const RUNTIME_PREFIX = 'greengateway-policy-studio-cluster-live-';
const LOG_PREFIX = '[policy-studio-cluster-fixture]';
const STARTED_AT = new Date().toISOString();

const workspaceRoot = path.resolve(
  path.dirname(fileURLToPath(import.meta.url)),
  '..',
  '..',
  '..',
);
const composeFile = path.join(workspaceRoot, 'docs', 'deployment', 'docker-compose.ha.yml');
const runtimeRoot = mkdtempSync(path.join(realpathSync(tmpdir()), RUNTIME_PREFIX));
const policyPath = path.join(runtimeRoot, 'policy.json');
const standaloneEnvPath = path.join(runtimeRoot, 'standalone.env');
const databaseUrlPath = path.join(runtimeRoot, 'database-url');
const rateLimitKeyName = 'rate-limit.key';
const gatewayLogPath = path.join(
  workspaceRoot,
  'admin-ui',
  'test-results',
  'policy-studio-cluster-live-gateway.log',
);

const { privateKey, publicKey } = generateKeyPairSync('rsa', { modulusLength: 2048 });
const jwks = {
  keys: [{ ...publicKey.export({ format: 'jwk' }), alg: 'RS256', kid: KEY_ID, use: 'sig' }],
};

const bearerTokens = {
  operator: signedToken('studio-operator', ['studio-operator']),
  reader: signedToken('studio-reader', ['studio-reader']),
};

const observed = { startedAt: STARTED_AT, upstreamCalls: 0 };

// Routes for the policy admin API, as the standalone Studio fixture has them
// (policy-studio-live-server.mjs): every unsafe method under
// /v1/admin/policy needs admin:policy:write unless a more specific route
// comes first.
const POLICY_ADMIN_ROUTES = [
  { methods: ['GET'], path_prefix: '/v1/admin/audit', permission: 'admin:audit:read' },
  { methods: ['GET'], path_prefix: '/v1/admin/policy', permission: 'admin:policy:read' },
  { methods: ['POST'], path_prefix: '/v1/admin/policy/validate', permission: 'admin:policy:read' },
  { methods: ['POST'], path_prefix: '/v1/admin/policy/tests/runs', permission: 'admin:policy:simulate' },
  { methods: ['POST'], path_prefix: '/v1/admin/policy/simulations', permission: 'admin:policy:simulate' },
  { methods: ['POST', 'DELETE'], path_prefix: '/v1/admin/policy/replays', permission: 'admin:policy:simulate' },
  { methods: ['POST', 'DELETE'], path_prefix: '/v1/admin/policy/analyses/suppressions', permission: 'admin:policy:write' },
  { methods: ['POST'], path_prefix: '/v1/admin/policy/analyses', permission: 'admin:policy:analyze' },
  { methods: ['POST'], path_prefix: '/v1/admin/policy/evidence', permission: 'admin:policy:evidence:read' },
  { methods: ['PUT', 'POST', 'PATCH', 'DELETE'], path_prefix: '/v1/admin/policy', permission: 'admin:policy:write' },
];

let containerId;
// Set once `docker run` is asked for: from then on shutdown removes the
// labelled containers, including one whose `docker run` it interrupted.
let databaseRequested = false;
let setupComplete = false;
let readyReported = false;
// Setup commands still running (docker, cargo, gateway migrate/import):
// shutdown kills them rather than leave them behind.
const setupProcesses = new Set();
let shuttingDown = false;
let gatewayLogFailed = false;
const replicaProcesses = new Map();
const pendingLines = new Map();

prepareRuntimeFiles();

const fixtureServer = createServer((request, response) => {
  const requestUrl = new URL(request.url ?? '/', `http://${HOST}:${FIXTURE_PORT}`);
  if (request.method === 'GET' && requestUrl.pathname === '/jwks.json') {
    return json(response, 200, jwks);
  }
  if (request.method === 'GET' && requestUrl.pathname === '/__fixture/tokens') {
    return json(response, 200, bearerTokens);
  }
  if (request.method === 'GET' && requestUrl.pathname === '/__fixture/state') {
    return json(response, 200, observed);
  }
  if (request.method === 'GET' && requestUrl.pathname === '/__fixture/ready') {
    // Ready only while both replicas answer /readyz with 200, asked now: a
    // replica that has stopped serving makes the fixture unready again.
    return void clusterReady().then(
      (ready) => {
        if (ready && !readyReported) {
          readyReported = true;
          progress('both replicas ready');
        }
        json(response, ready ? 200 : 503, { ready });
      },
      () => json(response, 503, { ready: false }),
    );
  }
  if (request.method === 'GET' && requestUrl.pathname.startsWith('/upstream/')) {
    observed.upstreamCalls += 1;
    return json(response, 200, { status: 'ok' });
  }
  return json(response, 404, { error: 'not_found' });
});

fixtureServer.on('error', (error) => {
  console.error(`${LOG_PREFIX} local service failed: ${error.message}`);
  void shutdown(1);
});

process.on('SIGINT', () => void shutdown(0));
process.on('SIGTERM', () => void shutdown(0));
process.on('uncaughtException', (error) => {
  console.error(`${LOG_PREFIX} uncaught failure: ${safeError(error)}`);
  void shutdown(1);
});
process.on('unhandledRejection', (error) => {
  console.error(`${LOG_PREFIX} unhandled failure: ${safeError(error)}`);
  void shutdown(1);
});

startGatewayLog();
fixtureServer.listen(FIXTURE_PORT, HOST, async () => {
  try {
    const image = await step('database image', pinnedDatabaseImage);
    await step('container sweep', removeLabelledContainers);
    await step('docker pull', () => pullImage(image));
    progress(`pulled ${image}`);
    databaseRequested = true;
    containerId = await step('docker run', () => runDatabase(image));
    await step('gateway build', buildGateway);
    await step('database readiness', waitForDatabase);
    progress(`PostgreSQL ready (container ${containerId.slice(0, 12)})`);
    await step('gateway migrate up', () => runGatewayCommand(['migrate', 'up']));
    await step('gateway import-standalone', () =>
      runGatewayCommand(['import-standalone', '--from', standaloneEnvPath, '--apply']),
    );
    progress('gateway migrate up and import-standalone done');
    await step('replica start', startReplicas);
    progress(`replicas ${REPLICAS.map((replica) => `${replica.name} (${replica.port})`).join(' and ')} started`);
    setupComplete = true;
  } catch (error) {
    // A setup command killed by shutdown is not a second failure to report.
    if (!shuttingDown) console.error(`${LOG_PREFIX} ${safeError(error)}`);
    await shutdown(1);
  }
});

/**
 * One console line per setup step, so a passing CI log shows the cluster was
 * really set up. No secrets: the DSN carries no password and no token is printed.
 */
function progress(message) {
  console.error(`${LOG_PREFIX} ${message}`);
}

/** Runs one setup step and names it in the failure. */
async function step(name, action) {
  try {
    return await action();
  } catch (error) {
    throw new Error(`${name} failed: ${safeError(error)}`);
  }
}

function prepareRuntimeFiles() {
  chmodSync(runtimeRoot, 0o700);
  writeFileSync(path.join(runtimeRoot, rateLimitKeyName), randomBytes(32), { mode: 0o600 });
  writeFileSync(
    databaseUrlPath,
    `postgresql://${DATABASE_ROLE}@${HOST}:${DATABASE_PORT}/${DATABASE_NAME}\n`,
    { mode: 0o600 },
  );
  // The source of the import: a standalone deployment that names only its
  // policy file, so the import carries the policy and nothing else.
  writeFileSync(standaloneEnvPath, `POLICY_FILE=${policyPath}\n`, { mode: 0o600 });
  writeFileSync(
    policyPath,
    JSON.stringify(
      {
        // 0.1.0, not 1.0.0: the import refuses a v1 document while no live
        // member of the deployment advertises reading it, and before the
        // replicas start there is none.
        schema_version: '0.1.0',
        id: 'policy-studio-cluster-live',
        default_action: 'deny',
        enforcement_mode: 'enforce',
        roles: {
          'studio-operator': {
            permissions: [
              'admin:policy:read',
              'admin:policy:write',
              'admin:policy:simulate',
              'admin:policy:analyze',
              'admin:policy:evidence:read',
              'admin:audit:read',
            ],
          },
          'studio-reader': { permissions: ['admin:policy:read'] },
        },
        rules: [
          // Observed, never enforced: a would-deny that still forwards.
          { id: 'upstream-watched', methods: ['GET'], path: '/upstream/watched', action: 'shadow' },
          { id: 'upstream-open', methods: ['GET'], path: '/upstream/**', action: 'allow' },
          // Never decides: the allow above matches first.
          { id: 'upstream-secret-blocked', methods: ['GET'], path: '/upstream/secret', action: 'deny' },
        ],
        routes: POLICY_ADMIN_ROUTES,
      },
      null,
      2,
    ),
    { mode: 0o600 },
  );
}

/** The `db` image of the HA compose file, refused unless digest-pinned. */
function pinnedDatabaseImage() {
  const lines = readFileSync(composeFile, 'utf8').split(/\r?\n/);
  const service = lines.findIndex((line) => /^ {2}db:\s*$/.test(line));
  if (service < 0) throw new Error(`no db service in ${path.relative(workspaceRoot, composeFile)}`);
  for (const line of lines.slice(service + 1)) {
    if (/^ {0,2}\S/.test(line)) break;
    const match = /^ {4}image:\s*(\S+)\s*$/.exec(line);
    if (match) {
      if (!PINNED_IMAGE.test(match[1])) {
        throw new Error(`the db image ${match[1]} is not a digest-pinned postgres image`);
      }
      return match[1];
    }
  }
  throw new Error(`the db service of ${path.relative(workspaceRoot, composeFile)} names no image`);
}

/**
 * Removes every container with this suite's label: at start, those a killed
 * earlier run left behind; at shutdown, this run's, even one whose
 * `docker run` was interrupted before it printed its id. Returns how many.
 */
async function removeLabelledContainers() {
  const bounded = { timeoutMs: DOCKER_COMMAND_TIMEOUT_MS };
  const listed = await runCaptured(
    'docker',
    ['ps', '--all', '--quiet', '--filter', `label=${CONTAINER_LABEL}`],
    'docker',
    process.env,
    bounded,
  );
  const ids = listed.stdout.split(/\s+/).filter(Boolean);
  if (ids.length > 0) await runCaptured('docker', ['rm', '--force', ...ids], 'docker', process.env, bounded);
  return ids.length;
}

async function pullImage(image) {
  for (let attempt = 1; attempt <= PULL_ATTEMPTS; attempt += 1) {
    try {
      await runCaptured('docker', ['pull', image], 'docker', process.env, { timeoutMs: PULL_ATTEMPT_TIMEOUT_MS });
      return;
    } catch (error) {
      console.error(`${LOG_PREFIX} pull attempt ${attempt} failed: ${safeError(error)}`);
      if (attempt === PULL_ATTEMPTS) throw error;
      await delay(PULL_RETRY_DELAYS_MS[attempt - 1]);
    }
  }
}

async function runDatabase(image) {
  const started = await runCaptured(
    'docker',
    [
      'run',
      '--detach',
      '--rm',
      '--label',
      CONTAINER_LABEL,
      '--publish',
      `${HOST}:${DATABASE_PORT}:5432`,
      '-e',
      `POSTGRES_USER=${DATABASE_ROLE}`,
      '-e',
      `POSTGRES_DB=${DATABASE_NAME}`,
      '-e',
      'POSTGRES_HOST_AUTH_METHOD=trust',
      image,
    ],
    'docker',
    process.env,
    { timeoutMs: DOCKER_COMMAND_TIMEOUT_MS },
  );
  const id = started.stdout.trim();
  if (!/^[0-9a-f]{12,64}$/.test(id)) throw new Error(`docker run printed no container id: ${id}`);
  return id;
}

/**
 * Polls over TCP inside the container: the image's init-time server listens
 * only on its Unix socket, so it is never taken for the real one.
 */
async function waitForDatabase() {
  const deadline = Date.now() + DATABASE_READY_TIMEOUT_MS;
  for (;;) {
    try {
      await runCaptured(
        'docker',
        ['exec', containerId, 'pg_isready', '-h', HOST, '-U', DATABASE_ROLE],
        'docker',
        process.env,
        { timeoutMs: READY_PROBE_TIMEOUT_MS },
      );
      return;
    } catch (error) {
      if (Date.now() + DATABASE_READY_POLL_MS > deadline) {
        throw new Error(`PostgreSQL was not ready within ${DATABASE_READY_TIMEOUT_MS / 1000} s: ${safeError(error)}`);
      }
      await delay(DATABASE_READY_POLL_MS);
    }
  }
}

async function buildGateway() {
  const cargo = process.platform === 'win32' ? 'cargo.exe' : 'cargo';
  await runInherited(
    cargo,
    ['build', '--manifest-path', path.join(workspaceRoot, 'Cargo.toml'), '-p', 'gateway'],
    workspaceRoot,
  );
}

function gatewayExecutable() {
  const configuredTarget = process.env.CARGO_TARGET_DIR;
  const targetRoot = configuredTarget
    ? path.resolve(workspaceRoot, configuredTarget)
    : path.join(workspaceRoot, 'target');
  return path.join(targetRoot, 'debug', process.platform === 'win32' ? 'gateway.exe' : 'gateway');
}

/**
 * `migrate up` and `import-standalone` with the cluster-side environment an
 * operator gives them (gateway/tests/ha/import_drill.rs, Target::environment),
 * and nothing local.
 */
async function runGatewayCommand(arguments_) {
  await runCaptured(gatewayExecutable(), arguments_, `gateway ${arguments_[0]}`, {
    ...baseEnvironment(),
    STATE_BACKEND: 'postgres',
    DEPLOYMENT_ID,
    DATABASE_URL_FILE: databaseUrlPath,
    DATABASE_TLS_MODE: 'loopback-dev',
    DATABASE_POOL_MAX: '2',
    CONNECTION_SECRETS_ROOT: runtimeRoot,
    RATE_LIMIT_KEYRING: rateLimitKeyring(),
  });
}

function startReplicas() {
  const executable = gatewayExecutable();
  for (const replica of REPLICAS) {
    const child = spawn(executable, [], {
      cwd: workspaceRoot,
      env: replicaEnvironment(replica),
      stdio: ['ignore', 'pipe', 'pipe'],
      windowsHide: true,
    });
    const source = `replica ${replica.name}`;
    let outputTail = '';
    const keep = (chunk) => {
      keepOutput(source, chunk);
      outputTail = `${outputTail}${chunk.toString('utf8')}`.slice(-8_192);
    };
    child.stdout.on('data', keep);
    child.stderr.on('data', keep);
    child.on('error', (error) => {
      console.error(`${LOG_PREFIX} replica ${replica.name} process failed: ${error.message}`);
      void shutdown(1);
    });
    child.on('exit', (code, signalName) => {
      if (shuttingDown) return;
      console.error(
        `${LOG_PREFIX} replica ${replica.name} exited early (${code ?? signalName ?? 'unknown'}). ${outputTail}`,
      );
      void shutdown(1);
    });
    replicaProcesses.set(replica.name, child);
  }
}

/**
 * The settings both replicas share. Cluster replicas must agree on their
 * static configuration (gateway/tests/ha/harness/mod.rs): only the listen
 * address, the DSN file, the audit file and the pool size may differ, and
 * these replicas differ only in the listen address and the audit file.
 */
function sharedEnvironment() {
  return {
    ...baseEnvironment(),
    STATE_BACKEND: 'postgres',
    DEPLOYMENT_ID,
    DATABASE_URL_FILE: databaseUrlPath,
    DATABASE_TLS_MODE: 'loopback-dev',
    CONNECTION_SECRETS_ROOT: runtimeRoot,
    RATE_LIMIT_KEYRING: rateLimitKeyring(),
    POLICY_TESTS_REQUIRED: 'true',
    AUTH_ENABLED: 'true',
    AUTH_MODE: 'required',
    AUTH_PROVIDERS: JSON.stringify([
      {
        name: 'policy-studio-cluster-jwt',
        type: 'jwt',
        audience: 'greengateway',
        jwks_url: `http://${HOST}:${FIXTURE_PORT}/jwks.json`,
        roles_claim: 'roles',
        // The shared denylist names a token by its jti.
        require_jti: true,
      },
    ]),
    CSRF_ENABLED: 'true',
    UPSTREAM_URL: `http://${HOST}:${FIXTURE_PORT}`,
    EGRESS_ALLOWED_HOSTS: HOST,
    EGRESS_DENY_PRIVATE_IPS: 'false',
    SHUTDOWN_DRAIN_DELAY_MS: '0',
    SHUTDOWN_TIMEOUT_MS: '1000',
    AUDIT_DRAIN_TIMEOUT_MS: '1000',
    RUST_LOG: 'warn',
  };
}

function replicaEnvironment(replica) {
  return {
    ...sharedEnvironment(),
    LISTEN_ADDR: `${HOST}:${replica.port}`,
    AUDIT_LOG_FILE: path.join(runtimeRoot, `audit-${replica.name}.log`),
  };
}

function rateLimitKeyring() {
  return JSON.stringify([{ id: 'studio-cluster-rate', file: rateLimitKeyName, role: 'primary' }]);
}

function baseEnvironment() {
  const environment = {};
  for (const name of ['PATH', 'Path', 'PATHEXT', 'SYSTEMROOT', 'SystemRoot', 'WINDIR', 'TEMP', 'TMP', 'TMPDIR', 'HOME', 'USERPROFILE']) {
    if (process.env[name] !== undefined) environment[name] = process.env[name];
  }
  return environment;
}

async function clusterReady() {
  if (!setupComplete || shuttingDown) return false;
  const statuses = await Promise.all(
    REPLICAS.map((replica) => probeStatus(`http://${HOST}:${replica.port}/readyz`)),
  );
  return statuses.every((status) => status === 200);
}

function probeStatus(target) {
  return new Promise((resolve) => {
    const probe = httpRequest(target, { method: 'GET', timeout: REPLICA_PROBE_TIMEOUT_MS }, (answer) => {
      answer.resume();
      resolve(answer.statusCode ?? 0);
    });
    probe.on('timeout', () => probe.destroy());
    probe.on('error', () => resolve(0));
    probe.end();
  });
}

/** Cargo's progress goes to the web server's own output, as in the standalone fixture. */
function runInherited(command, arguments_, cwd) {
  return new Promise((resolve, reject) => {
    const child = tracked(spawn(command, arguments_, { cwd, env: process.env, stdio: 'inherit', windowsHide: true }));
    child.on('error', reject);
    child.on('exit', (code, signalName) => {
      if (code === 0) {
        resolve();
        return;
      }
      reject(new Error(`${command} exited with ${code ?? signalName ?? 'unknown status'}`));
    });
  });
}

/** Keeps a setup command in `setupProcesses` until it has finished. */
function tracked(child) {
  setupProcesses.add(child);
  child.once('close', () => setupProcesses.delete(child));
  child.once('error', () => setupProcesses.delete(child));
  return child;
}

/**
 * Runs a command to completion, keeping its output in the log file. Rejects
 * with the tail of its stderr (or stdout) unless it exits 0. With
 * `timeoutMs`, a command still running then is killed and rejects.
 */
function runCaptured(command, arguments_, source, environment = process.env, { timeoutMs } = {}) {
  return new Promise((resolve, reject) => {
    const child = tracked(
      spawn(command, arguments_, {
        cwd: workspaceRoot,
        env: environment,
        stdio: ['ignore', 'pipe', 'pipe'],
        windowsHide: true,
      }),
    );
    let timedOut = false;
    const timer =
      timeoutMs === undefined
        ? undefined
        : setTimeout(() => {
            timedOut = true;
            child.kill('SIGKILL');
          }, timeoutMs);
    let stdout = '';
    let stderr = '';
    child.stdout.on('data', (chunk) => {
      keepOutput(source, chunk);
      stdout += chunk.toString('utf8');
    });
    child.stderr.on('data', (chunk) => {
      keepOutput(source, chunk);
      stderr = `${stderr}${chunk.toString('utf8')}`.slice(-4_096);
    });
    child.on('error', (error) => {
      clearTimeout(timer);
      reject(error);
    });
    child.on('close', (code, signalName) => {
      clearTimeout(timer);
      flushOutput(source);
      if (timedOut) {
        reject(new Error(`${path.basename(command)} ${arguments_[0]} did not finish within ${timeoutMs / 1000} s`));
        return;
      }
      if (code === 0) {
        resolve({ stdout, stderr });
        return;
      }
      const tail = (stderr.trim() || stdout.trim()).slice(-2_048);
      reject(
        new Error(
          `${path.basename(command)} ${arguments_[0]} exited with ${code ?? signalName ?? 'unknown status'}${tail ? `: ${tail}` : ''}`,
        ),
      );
    });
  });
}

function signedToken(subject, roles) {
  const now = Math.floor(Date.now() / 1000);
  const header = base64Url(JSON.stringify({ alg: 'RS256', kid: KEY_ID, typ: 'JWT' }));
  const payload = base64Url(
    JSON.stringify({
      sub: subject,
      aud: 'greengateway',
      email: `${subject}@example.test`,
      roles,
      iat: now,
      exp: now + 3_600,
      jti: `${subject}-${randomUUID()}`,
    }),
  );
  const signingInput = `${header}.${payload}`;
  const signature = sign('RSA-SHA256', Buffer.from(signingInput), privateKey).toString('base64url');
  return `${signingInput}.${signature}`;
}

function base64Url(value) {
  return Buffer.from(value).toString('base64url');
}

function json(response, status, body) {
  const encoded = JSON.stringify(body);
  response.writeHead(status, {
    'Cache-Control': 'no-store',
    'Content-Length': Buffer.byteLength(encoded),
    'Content-Type': 'application/json',
  });
  response.end(encoded);
}

function delay(milliseconds) {
  return new Promise((resolve) => setTimeout(resolve, milliseconds));
}

// The log file is diagnostics: a failure to create or append to it is
// reported once and never stops the run.
function startGatewayLog() {
  try {
    mkdirSync(path.dirname(gatewayLogPath), { recursive: true });
    writeFileSync(gatewayLogPath, '', { mode: 0o600 });
    console.error(`${LOG_PREFIX} gateway output: ${path.relative(workspaceRoot, gatewayLogPath)}`);
  } catch (error) {
    gatewayLogNotKept(error);
  }
}

// Appends whole lines, each prefixed with its source, as they arrive, so a
// fixture killed mid-run loses nothing already written and the two replicas'
// lines never run into each other.
function keepOutput(source, chunk) {
  const text = `${pendingLines.get(source) ?? ''}${chunk.toString('utf8')}`;
  const end = text.lastIndexOf('\n');
  if (end < 0) {
    pendingLines.set(source, text);
    return;
  }
  pendingLines.set(source, text.slice(end + 1));
  appendLog(source, text.slice(0, end + 1));
}

function flushOutput(source) {
  const rest = pendingLines.get(source);
  pendingLines.delete(source);
  if (rest) appendLog(source, `${rest}\n`);
}

function appendLog(source, text) {
  if (gatewayLogFailed) return;
  const prefixed = text
    .split('\n')
    .slice(0, -1)
    .map((line) => `[${source}] ${line}\n`)
    .join('');
  try {
    appendFileSync(gatewayLogPath, prefixed);
  } catch (error) {
    gatewayLogNotKept(error);
  }
}

function gatewayLogNotKept(error) {
  gatewayLogFailed = true;
  console.error(`${LOG_PREFIX} gateway output not kept: ${safeError(error)}`);
}

async function shutdown(exitCode) {
  if (shuttingDown) return;
  shuttingDown = true;
  // A signal during setup: stop the command in flight (a pull, `docker run`,
  // cargo or a gateway command) instead of leaving it running.
  for (const child of setupProcesses) {
    if (child.exitCode === null && child.signalCode === null) child.kill('SIGKILL');
  }
  await Promise.all(
    [...replicaProcesses.values()].map(async (child) => {
      if (child.exitCode !== null || child.signalCode !== null) return;
      child.kill();
      await Promise.race([
        new Promise((resolve) => child.once('exit', resolve)),
        delay(1_000),
      ]);
      if (child.exitCode === null && child.signalCode === null) child.kill('SIGKILL');
    }),
  );
  for (const source of [...pendingLines.keys()]) flushOutput(source);
  await new Promise((resolve) => fixtureServer.close(resolve));
  // By label rather than by id alone: `docker run` may have created the
  // container without having printed its id yet.
  if (containerId || databaseRequested) {
    try {
      const removed = await removeLabelledContainers();
      if (removed > 0) progress(`removed the PostgreSQL container (${removed})`);
    } catch (error) {
      console.error(`${LOG_PREFIX} container removal failed: ${safeError(error)}`);
      exitCode = 1;
    }
  }
  const canonicalTemp = realpathSync(tmpdir());
  const resolvedRoot = path.resolve(runtimeRoot);
  if (
    path.dirname(resolvedRoot) === canonicalTemp &&
    path.basename(resolvedRoot).startsWith(RUNTIME_PREFIX)
  ) {
    rmSync(resolvedRoot, { force: true, recursive: true });
  }
  process.exit(exitCode);
}

function safeError(error) {
  return error instanceof Error ? error.message : String(error);
}
