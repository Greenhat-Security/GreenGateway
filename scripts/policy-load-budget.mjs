// Whether the heaviest policy analysis a gateway admits slows the requests it
// is serving (issue #243, checklist item 22; docs/performance/policy-load.md).
//
// Starts a real standalone gateway over a loopback upstream, fills its audit
// store with the most records one replay may read, and offers the same steady
// request rate three times: alone, under load, and alone again. The load is
// everything the gateway will run at once: one replay, more queued behind it,
// and as many analyses as it admits, each over a policy just inside the
// analyzer's comparison bound. The added p95 and p99 and the added memory must
// stay inside the budgets below.
//
// Before and after, with no gateway running, it offers the same rate to a
// server that only commits a small SQLite transaction and answers, and then
// keeps every core busy to see how much of them it gets. A machine that is
// slow at either cannot measure the gateway: the run is void, whatever it
// found, and is repeated. A void run never passes.
//
// It also times the disk on SQLite checkpoints as large and as frequent as the
// gateway's. That figure decides nothing; it is there to read beside a failure.
//
//   node scripts/policy-load-budget.mjs --gateway target/release/gateway --output report.json
import { spawn } from 'node:child_process';
import { generateKeyPairSync, randomUUID, sign } from 'node:crypto';
import { mkdtempSync, readFileSync, realpathSync, rmSync, writeFileSync } from 'node:fs';
import { Agent, createServer, request as httpRequest } from 'node:http';
import { availableParallelism, tmpdir } from 'node:os';
import path from 'node:path';
import { DatabaseSync } from 'node:sqlite';
import { parseArgs } from 'node:util';
import { Worker } from 'node:worker_threads';

// The budgets (docs/performance/policy-load.md). A change that cannot meet
// one redesigns; it does not raise the number here.
const BUDGET = { addedP95Ms: 10, addedP99Ms: 25, addedRssMiB: 256 };
// Bounds the documentation states, which the run has to reach to be a maximum.
const REPLAY_RECORDS = 100_000;
const RUNNING_ANALYSES = 2;
const PENDING_REPLAYS = 4;
// 1,900 rules are 1.8 million pairs, inside the analyzer's 2 million.
const CANDIDATE_RULES = 1_900;
// The most a quiet request may take, p99: one budget's worth. Slower than
// that, an added 25 ms no longer stands out, so the comparison proves nothing.
const QUIET_P99_MS = 25;
// The machine check: its slowest acceptable p99, and the most of its cores'
// time that may go to anything else, another tenant of the host included.
const MACHINE_P99_MS = 10;
const MACHINE_LOST_CPU_PERCENT = 10;
const MACHINE_SECONDS = 5;
const MACHINE_CPU_SECONDS = 2;
// What the gateway's audit store does at the offered rate: SQLite checkpoints
// every 1,000 pages, about seven times a second, into a store of this order.
const CHECKPOINTS = 60;
const CHECKPOINT_PAGES = 1_000;
const CHECKPOINT_INTERVAL_MS = 150;
const CHECKPOINT_STORE_PAGES = 20_000;
const ATTEMPTS = 3;
const ATTEMPT_PAUSE_MS = 60_000;
// The exit code when no attempt found the machine fit to measure on.
const EXIT_INCONCLUSIVE = 3;

const { values: options } = parseArgs({
  options: {
    gateway: { type: 'string' },
    output: { type: 'string' },
    rate: { type: 'string', default: '200' },
    seconds: { type: 'string', default: '20' },
  },
});
if (!options.gateway || !options.output) {
  console.error('usage: policy-load-budget.mjs --gateway <release binary> --output <report.json>');
  process.exit(2);
}
const rate = Number(options.rate);
const seconds = Number(options.seconds);
if (!(rate > 0) || !(seconds >= 5)) {
  console.error('--rate must be positive and --seconds at least 5');
  process.exit(2);
}

const HOST = '127.0.0.1';
const KEY_ID = 'policy-load';
// Both set by each attempt, which starts from an empty directory.
let root;
let auditPath;
const agent = new Agent({ keepAlive: true });
const { privateKey, publicKey } = generateKeyPairSync('ec', { namedCurve: 'P-256' });
const jwks = { keys: [{ ...publicKey.export({ format: 'jwk' }), alg: 'ES256', kid: KEY_ID, use: 'sig' }] };
let gateway;

function token(subject) {
  const now = Math.floor(Date.now() / 1000);
  const part = (value) => Buffer.from(JSON.stringify(value)).toString('base64url');
  const input = `${part({ alg: 'ES256', kid: KEY_ID, typ: 'JWT' })}.${part({
    sub: subject,
    aud: 'greengateway',
    roles: ['operator'],
    iat: now,
    exp: now + 3_600,
    jti: randomUUID(),
  })}`;
  const signature = sign('sha256', Buffer.from(input), { key: privateKey, dsaEncoding: 'ieee-p1363' });
  return `${input}.${signature.toString('base64url')}`;
}

const upstream = createServer((request, response) => {
  request.resume();
  const body = JSON.stringify(request.url === '/jwks.json' ? jwks : { status: 'ok' });
  response.writeHead(200, { 'Content-Type': 'application/json', 'Content-Length': Buffer.byteLength(body) });
  response.end(body);
});

const listen = (server) =>
  new Promise((resolve, reject) => {
    server.once('error', reject);
    server.listen(0, HOST, () => resolve(server.address().port));
  });

async function freePort() {
  const probe = createServer();
  const port = await listen(probe);
  await new Promise((resolve) => probe.close(resolve));
  return port;
}

const delay = (ms) => new Promise((resolve) => setTimeout(resolve, ms));

function call(port, method, url, { bearer, body } = {}) {
  return new Promise((resolve, reject) => {
    const encoded = body === undefined ? undefined : JSON.stringify(body);
    const request = httpRequest(
      {
        agent,
        host: HOST,
        port,
        method,
        path: url,
        headers: {
          ...(bearer ? { Authorization: `Bearer ${bearer}` } : {}),
          ...(encoded === undefined
            ? {}
            : { 'Content-Type': 'application/json', 'Content-Length': Buffer.byteLength(encoded) }),
        },
      },
      (response) => {
        const chunks = [];
        response.on('data', (chunk) => chunks.push(chunk));
        response.on('error', reject);
        response.on('end', () =>
          resolve({ status: response.statusCode, headers: response.headers, text: Buffer.concat(chunks).toString() }),
        );
      },
    );
    request.on('error', reject);
    request.end(encoded);
  });
}

async function start(upstreamPort) {
  const port = await freePort();
  let output = '';
  gateway = spawn(path.resolve(options.gateway), [], {
    cwd: root,
    env: {
      PATH: process.env.PATH ?? '',
      LISTEN_ADDR: `${HOST}:${port}`,
      AUDIT_SQLITE_PATH: auditPath,
      DISCOVERY_SQLITE_PATH: path.join(root, 'discovery.sqlite'),
      PRINCIPAL_SQLITE_PATH: path.join(root, 'principals.sqlite'),
      SERVICE_TOKEN_SQLITE_PATH: path.join(root, 'tokens.sqlite'),
      POLICY_FILE: path.join(root, 'policy.json'),
      AUTH_ENABLED: 'true',
      AUTH_MODE: 'required',
      AUTH_PROVIDERS: JSON.stringify([
        {
          name: 'policy-load',
          type: 'jwt',
          audience: 'greengateway',
          jwks_url: `http://${HOST}:${upstreamPort}/jwks.json`,
          roles_claim: 'roles',
          require_jti: false,
        },
      ]),
      // The limiter is not what this measures.
      RATE_LIMIT_READ_RPS: '100000',
      RATE_LIMIT_READ_BURST: '100000',
      RATE_LIMIT_WRITE_RPS: '100000',
      RATE_LIMIT_WRITE_BURST: '100000',
      UPSTREAM_URL: `http://${HOST}:${upstreamPort}`,
      EGRESS_ALLOWED_HOSTS: HOST,
      EGRESS_DENY_PRIVATE_IPS: 'false',
      SHUTDOWN_DRAIN_DELAY_MS: '0',
      SHUTDOWN_TIMEOUT_MS: '2000',
      RUST_LOG: 'warn',
    },
    stdio: ['ignore', 'pipe', 'pipe'],
  });
  const keep = (chunk) => {
    output = `${output}${chunk}`.slice(-4_096);
  };
  gateway.stdout.on('data', keep);
  gateway.stderr.on('data', keep);
  for (let attempt = 0; attempt < 300; attempt += 1) {
    if (gateway.exitCode !== null) throw new Error(`the gateway exited early: ${output}`);
    const ready = await call(port, 'GET', '/readyz').catch(() => undefined);
    if (ready?.status === 200) return port;
    await delay(100);
  }
  throw new Error(`the gateway did not become ready: ${output}`);
}

async function stop() {
  // A process a signal ended has no exit code.
  if (!gateway || gateway.exitCode !== null || gateway.signalCode !== null) return;
  const exited = new Promise((resolve) => gateway.once('exit', resolve));
  gateway.kill('SIGTERM');
  const kill = setTimeout(() => gateway.kill('SIGKILL'), 10_000);
  await exited;
  clearTimeout(kill);
}

const RULE = { id: 'served', methods: ['GET'], path: '/work/**', action: 'allow' };

function writePolicy() {
  const admin = (methods, suffix, permission) => ({
    methods,
    path_prefix: `/v1/admin/${suffix}`,
    permission,
  });
  const document = {
    schema_version: '1.0.0',
    id: 'policy-load',
    default_action: 'deny',
    enforcement_mode: 'enforce',
    roles: {
      operator: {
        permissions: ['admin:policy:read', 'admin:policy:simulate', 'admin:policy:analyze', 'admin:audit:read'],
      },
    },
    rules: [RULE],
    routes: [
      { id: 'policy-read', ...admin(['GET'], 'policy', 'admin:policy:read') },
      { id: 'replays', ...admin(['POST', 'DELETE'], 'policy/replays', 'admin:policy:simulate') },
      { id: 'analyses', ...admin(['POST'], 'policy/analyses', 'admin:policy:analyze') },
    ],
  };
  writeFileSync(path.join(root, 'policy.json'), JSON.stringify(document), { mode: 0o600 });
  return document;
}

/** The recorded rows, repeated under new ids until a replay's bound is full. */
function fillAudit() {
  const database = new DatabaseSync(auditPath);
  try {
    const rows = database.prepare('SELECT * FROM audit_events ORDER BY id').all();
    const requests = new Map();
    for (const { id: _, ...row } of rows) {
      requests.set(row.request_id, [...(requests.get(row.request_id) ?? []), row]);
    }
    const groups = [...requests.values()];
    const columns = Object.keys(groups[0][0]);
    const insert = database.prepare(
      `INSERT INTO audit_events (${columns.join(', ')}) VALUES (${columns.map(() => '?').join(', ')})`,
    );
    let count = rows.length;
    database.exec('BEGIN');
    for (let turn = 0; count < REPLAY_RECORDS; turn += 1) {
      const requestId = randomUUID();
      for (const row of groups[turn % groups.length]) {
        const copy = { ...row, event_id: randomUUID(), request_id: requestId };
        insert.run(...columns.map((column) => copy[column]));
        count += 1;
      }
    }
    database.exec('COMMIT');
    return count;
  } finally {
    database.close();
  }
}

/** Forgets the gateway's peak memory, so the next reading covers what follows. */
function resetPeakMemory() {
  writeFileSync(`/proc/${gateway.pid}/clear_refs`, '5');
}

/** The most memory the gateway held since the last reset, however briefly. */
function peakMemoryMiB() {
  const line = readFileSync(`/proc/${gateway.pid}/status`, 'utf8').match(/^VmHWM:\s+(\d+) kB/m);
  return Number(line[1]) / 1024;
}

/**
 * Offers `rate` requests a second whatever the server does with them, and
 * times each from when it was due, so a stall counts against every request it
 * held up.
 */
async function offer(port, duration, options) {
  const total = Math.round(rate * duration);
  const latencies = [];
  const failures = {};
  const inFlight = [];
  const started = performance.now();
  for (let index = 0; index < total; index += 1) {
    const due = started + (index * 1_000) / rate;
    const wait = due - performance.now();
    if (wait > 0) await delay(wait);
    inFlight.push(
      call(port, 'GET', `/work/${index % 100}`, options).then(
        ({ status }) => {
          if (status === 200) latencies.push(performance.now() - due);
          else failures[status] = (failures[status] ?? 0) + 1;
        },
        () => {
          failures.transport = (failures.transport ?? 0) + 1;
        },
      ),
    );
  }
  await Promise.all(inFlight);
  latencies.sort((left, right) => left - right);
  const quantile = (q) => latencies[Math.max(0, Math.ceil(q * latencies.length) - 1)];
  return {
    offered: total,
    served: latencies.length,
    failures,
    p50Ms: quantile(0.5),
    p95Ms: quantile(0.95),
    p99Ms: quantile(0.99),
    maxMs: latencies.at(-1),
  };
}

async function measure(port, bearer) {
  return { ...(await offer(port, seconds, { bearer })), peakRssMiB: peakMemoryMiB() };
}

/**
 * How fast this machine is without a gateway: the same rate over loopback to
 * a server that commits one small transaction a request, with the journal
 * settings of the gateway's audit store, then the time its cores lose. It
 * needs what the gateway needs, free cores and a disk that answers, and runs
 * none of its code.
 */
async function measureMachine() {
  const database = new DatabaseSync(path.join(root, `machine-${randomUUID()}.sqlite`));
  database.exec('PRAGMA journal_mode = WAL; PRAGMA synchronous = NORMAL; CREATE TABLE work (body TEXT)');
  const insert = database.prepare('INSERT INTO work (body) VALUES (?)');
  const row = 'x'.repeat(1_024);
  const server = createServer((request, response) => {
    request.resume();
    insert.run(row);
    response.writeHead(200, { 'Content-Length': 0 });
    response.end();
  });
  try {
    const requests = await offer(await listen(server), MACHINE_SECONDS);
    return { ...requests, checkpoint: await measureCheckpoints(), lostCpuPercent: await lostCpuPercent() };
  } finally {
    server.closeAllConnections();
    server.close();
    database.close();
  }
}

/**
 * How long the disk takes over a checkpoint like the gateway's: it writes back
 * pages from all over the store and waits until they are on the disk. The
 * request check above makes only one or two in its whole run, too few for a
 * slow disk to show at its p99. Reported, with no limit: GitHub's runners take
 * 38 to 61 ms at p95 and have passed on other nights.
 */
async function measureCheckpoints() {
  const file = path.join(root, `checkpoints-${randomUUID()}.sqlite`);
  const database = new DatabaseSync(file);
  try {
    database.exec(
      'PRAGMA journal_mode = WAL; PRAGMA synchronous = NORMAL; PRAGMA wal_autocheckpoint = 0; CREATE TABLE pages (id INTEGER PRIMARY KEY, body TEXT)',
    );
    // One row fills more than half a page, so each has a page of its own.
    const insert = database.prepare('INSERT INTO pages (body) VALUES (?)');
    database.exec('BEGIN');
    for (let index = 0; index < CHECKPOINT_STORE_PAGES; index += 1) insert.run('x'.repeat(3_000));
    database.exec('COMMIT; PRAGMA wal_checkpoint(TRUNCATE)');
    const update = database.prepare('UPDATE pages SET body = ? WHERE id = ?');
    const times = [];
    let page = 0;
    for (let round = 0; round < CHECKPOINTS; round += 1) {
      const started = performance.now();
      const body = String.fromCharCode(97 + (round % 26)).repeat(3_000);
      database.exec('BEGIN');
      for (let index = 0; index < CHECKPOINT_PAGES; index += 1) {
        // A stride prime to the size visits every page once, never in order.
        page = (page + 7_919) % CHECKPOINT_STORE_PAGES;
        update.run(body, page + 1);
      }
      database.exec('COMMIT');
      const written = performance.now();
      database.exec('PRAGMA wal_checkpoint(PASSIVE)');
      times.push(performance.now() - written);
      await delay(Math.max(0, CHECKPOINT_INTERVAL_MS - (performance.now() - started)));
    }
    times.sort((left, right) => left - right);
    const quantile = (q) => times[Math.max(0, Math.ceil(q * times.length) - 1)];
    return { p50Ms: quantile(0.5), p95Ms: quantile(0.95), maxMs: times.at(-1) };
  } finally {
    database.close();
    for (const suffix of ['', '-wal', '-shm']) rmSync(`${file}${suffix}`, { force: true });
  }
}

/**
 * The share of every core's time that went to something else while one thread
 * a core did nothing but read the clock: a gap of over a millisecond between
 * two readings is time the thread was not running, whether this system or the
 * host underneath it took the core away.
 */
async function lostCpuPercent() {
  const spin = `
    const { parentPort, workerData } = require('node:worker_threads');
    const started = performance.now();
    let last = started;
    let lost = 0;
    while (last - started < workerData) {
      const now = performance.now();
      if (now - last > 1) lost += now - last;
      last = now;
    }
    parentPort.postMessage((lost * 100) / (last - started));
  `;
  const shares = await Promise.all(
    Array.from(
      { length: availableParallelism() },
      () =>
        new Promise((resolve, reject) => {
          const worker = new Worker(spin, { eval: true, workerData: MACHINE_CPU_SECONDS * 1_000 });
          worker.once('message', resolve);
          worker.once('error', reject);
        }),
    ),
  );
  return shares.reduce((sum, share) => sum + share, 0) / shares.length;
}

const machineIsSlow = (machine) =>
  machine.served !== machine.offered ||
  machine.p99Ms > MACHINE_P99_MS ||
  machine.lostCpuPercent > MACHINE_LOST_CPU_PERCENT;

/** Keeps every slot the gateway has for replays and analyses occupied. */
function startLoad(port, policy, etag) {
  const candidate = {
    source: 'inline',
    policy: {
      ...policy,
      rules: [
        ...Array.from({ length: CANDIDATE_RULES - 1 }, (_, index) => ({
          id: `bulk-${index}`,
          methods: ['GET'],
          path: `/bulk/${index}/**`,
          action: index % 2 === 0 ? 'deny' : 'allow',
        })),
        RULE,
      ],
    },
  };
  const seen = { analyses: 0, analysesRefusedBusy: 0, replays: 0, replaysRefusedBusy: 0, replaysFinished: 0, replayRecordsRead: 0, unexpected: {} };
  const note = (kind, response) => {
    const key = `${kind} ${response.status}`;
    seen.unexpected[key] ??= response.text.slice(0, 300);
  };
  let running = true;
  const from = new Date(Date.now() - 24 * 3_600_000).toISOString();

  // One caller more than the gateway admits, here and for replays: the last
  // is refused, which is how the run shows the bound was reached.
  const analyses = Array.from({ length: RUNNING_ANALYSES + 1 }, async (_, index) => {
    const bearer = token(`analyst-${index}`);
    while (running) {
      const response = await call(port, 'POST', '/v1/admin/policy/analyses', {
        bearer,
        body: { schema_version: 'policy-analysis.v1', base_etag: etag, candidate },
      });
      if (response.status === 200) seen.analyses += 1;
      else if (response.status === 429) {
        seen.analysesRefusedBusy += 1;
        await delay(50);
      } else {
        note('analysis', response);
        await delay(500);
      }
    }
  });
  const replays = Array.from({ length: PENDING_REPLAYS + 1 }, async (_, index) => {
    const bearer = token(`replayer-${index}`);
    while (running) {
      const created = await call(port, 'POST', '/v1/admin/policy/replays', {
        bearer,
        body: {
          schema_version: 'policy-replay.v1',
          base_etag: etag,
          candidate,
          window: { from },
          projections: ['as_authored', 'enforce_all_shadow'],
        },
      });
      if (created.status === 429) {
        seen.replaysRefusedBusy += 1;
        await delay(50);
        continue;
      }
      if (created.status !== 202) {
        note('replay', created);
        await delay(500);
        continue;
      }
      seen.replays += 1;
      const location = created.headers.location;
      while (running) {
        const job = JSON.parse((await call(port, 'GET', location, { bearer })).text);
        const read = job.progress?.scanned_records ?? 0;
        seen.replayRecordsRead = Math.max(seen.replayRecordsRead, read);
        if (!['queued', 'running'].includes(job.state)) {
          seen.replaysFinished += 1;
          // A replay that failed was no load.
          if (!['completed', 'completed_incomplete'].includes(job.state)) {
            seen.unexpected[`replay ${job.state}`] ??= JSON.stringify(job).slice(0, 300);
          }
          break;
        }
        await delay(100);
      }
      await call(port, 'DELETE', location, { bearer });
    }
  });
  return {
    seen,
    async stop() {
      running = false;
      await Promise.all([...analyses, ...replays]);
    },
  };
}

async function measureGateway() {
  const policy = writePolicy();
  let port = await start(upstream.address().port);
  const bearer = token('caller');
  for (let index = 0; index < 200; index += 1) {
    const warm = await call(port, 'GET', `/work/${index}`, { bearer });
    if (warm.status !== 200) throw new Error(`the data plane answered ${warm.status}: ${warm.text}`);
  }
  await stop();
  const auditRecords = fillAudit();
  port = await start(upstream.address().port);
  const current = await call(port, 'GET', '/v1/admin/policy', { bearer });
  if (current.status !== 200) throw new Error(`the policy read answered ${current.status}: ${current.text}`);

  resetPeakMemory();
  const before = await measure(port, bearer);
  // From before the load starts, so its first allocations count too.
  resetPeakMemory();
  const load = startLoad(port, policy, current.headers.etag);
  await delay(1_000);
  const loaded = await measure(port, bearer);
  const ready = (await call(port, 'GET', '/readyz')).status;
  await load.stop();
  resetPeakMemory();
  const after = await measure(port, bearer);

  // The slower of the two quiet runs, so a machine that got busier part way
  // through is not read as the load's doing.
  const quiet = {
    p95Ms: Math.max(before.p95Ms, after.p95Ms),
    p99Ms: Math.max(before.p99Ms, after.p99Ms),
  };
  const added = {
    p95Ms: loaded.p95Ms - quiet.p95Ms,
    p99Ms: loaded.p99Ms - quiet.p99Ms,
    rssMiB: loaded.peakRssMiB - before.peakRssMiB,
  };
  const problems = [];
  const check = (holds, problem) => {
    if (!holds) problems.push(problem);
  };
  for (const [name, phase] of Object.entries({ before, loaded, after })) {
    check(phase.served === phase.offered, `${name}: ${phase.offered - phase.served} requests were not served`);
  }
  for (const [name, phase] of Object.entries({ before, after })) {
    check(
      phase.p99Ms <= QUIET_P99_MS,
      `${name}: p99 was ${phase.p99Ms?.toFixed(1)} ms without any load, over ${QUIET_P99_MS}, too slow to compare with`,
    );
  }
  check(ready === 200, `readiness answered ${ready} under load`);
  check(auditRecords >= REPLAY_RECORDS, 'the audit store is not full');
  check(load.seen.analyses >= RUNNING_ANALYSES, 'too few analyses finished to call this a load');
  check(load.seen.analysesRefusedBusy > 0, 'the analysis bound was never reached');
  check(load.seen.replays >= PENDING_REPLAYS, 'too few replays were admitted to call this a load');
  check(load.seen.replaysRefusedBusy > 0, 'the replay bound was never reached');
  check(load.seen.replayRecordsRead > 0, 'no replay read a record');
  check(Object.keys(load.seen.unexpected).length === 0, 'the load drew unexpected answers');
  check(added.p95Ms <= BUDGET.addedP95Ms, `p95 grew by ${added.p95Ms.toFixed(1)} ms, over ${BUDGET.addedP95Ms}`);
  check(added.p99Ms <= BUDGET.addedP99Ms, `p99 grew by ${added.p99Ms.toFixed(1)} ms, over ${BUDGET.addedP99Ms}`);
  check(added.rssMiB <= BUDGET.addedRssMiB, `memory grew by ${added.rssMiB.toFixed(0)} MiB, over ${BUDGET.addedRssMiB}`);
  return {
    auditRecords,
    before,
    loaded,
    after,
    added,
    load: load.seen,
    problems,
  };
}

/** One measurement between two checks of the machine, in its own directory. */
async function attempt() {
  root = mkdtempSync(path.join(realpathSync(tmpdir()), 'greengateway-policy-load-'));
  auditPath = path.join(root, 'audit.sqlite');
  try {
    const machine = { before: await measureMachine() };
    if (machineIsSlow(machine.before)) return { inconclusive: true, machine };
    const result = await measureGateway();
    // Only a stopped gateway cannot be what slows the machine.
    await stop();
    machine.after = await measureMachine();
    return { inconclusive: machineIsSlow(machine.after), machine, ...result };
  } finally {
    await stop();
    rmSync(root, { force: true, recursive: true });
  }
}

async function run() {
  await listen(upstream);
  const voided = [];
  let result = await attempt();
  while (result.inconclusive && voided.length + 1 < ATTEMPTS) {
    voided.push(result);
    console.error('This machine is too slow to measure on right now; trying again in a minute.');
    await delay(ATTEMPT_PAUSE_MS);
    result = await attempt();
  }
  if (result.inconclusive) {
    result.problems = [
      `inconclusive: with no gateway running, this machine was too slow in each of ${ATTEMPTS} attempts: over ${MACHINE_P99_MS} ms (p99) for a request that only commits a small transaction, or over ${MACHINE_LOST_CPU_PERCENT}% of its cores' time lost; nothing was learned about the gateway, so run it again on another machine`,
      ...(result.problems ?? []),
    ];
  }
  if (!result.inconclusive && result.problems.length > 0) {
    const { before, after } = result.machine;
    result.notes = [
      `with no gateway running, a checkpoint like the gateway's took this disk up to ${Math.max(before.checkpoint.maxMs, after.checkpoint.maxMs).toFixed(0)} ms; to tell a stalled disk from a slower gateway, run the last build that passed and this one in turns on one idle machine`,
    ];
  }
  return {
    schema_version: 2,
    rate,
    seconds,
    cores: availableParallelism(),
    budget: { ...BUDGET, quietP99Ms: QUIET_P99_MS, machineP99Ms: MACHINE_P99_MS, machineLostCpuPercent: MACHINE_LOST_CPU_PERCENT },
    ...result,
    voided,
  };
}

try {
  const report = await run();
  writeFileSync(options.output, `${JSON.stringify(report, null, 2)}\n`);
  console.log(JSON.stringify(report, null, 2));
  if (report.inconclusive) process.exitCode = EXIT_INCONCLUSIVE;
  else if (report.problems.length > 0) process.exitCode = 1;
} catch (error) {
  console.error(error);
  process.exitCode = 1;
} finally {
  upstream.closeAllConnections();
  upstream.close();
  agent.destroy();
}
