#!/usr/bin/env node
// Runs GreenGateway's quick start with Docker Compose. It installs nothing else.
import { spawnSync } from 'node:child_process';
import { readFileSync } from 'node:fs';
import { connect, createServer } from 'node:net';
import { fileURLToPath } from 'node:url';

const USAGE = `Usage: ai-gg [command]

Runs GreenGateway in front of a sample API on this machine. Needs Docker.

  start    Start it, make a few sample calls and print a sign-in token (default).
           Run it again for a new token.
           --port N  Use another port than 8080. It is kept until you remove it.
  token    Print a token and nothing else. Start it first.
           --role R  admin (default), auditor, approver or agent.
           --user U  Name the person, to sign in as someone else.
  stop     Stop it and keep its data.
  remove   Stop it and delete its data.

  --help, --version`;

const composeFile = fileURLToPath(new URL('../quickstart/docker-compose.quickstart.yml', import.meta.url));
const compose = (args, options) => spawnSync('docker', ['compose', '-f', composeFile, ...args], options);

function fail(message) {
  console.error(message);
  process.exit(1);
}

function requireDocker() {
  const check = (...args) => spawnSync('docker', args, { stdio: 'ignore' });
  if (check('--version').error) {
    fail('GreenGateway runs in Docker, which is not installed. Get it at https://docs.docker.com/get-started/get-docker/');
  }
  if (check('compose', 'version').status !== 0) {
    fail('Docker Compose is missing. Get it at https://docs.docker.com/compose/install/');
  }
  if (check('info').status !== 0) {
    fail('Docker is installed, but this user cannot reach it. Start Docker and try again. "docker info" shows the reason.');
  }
}

/** The port a running quick start uses, or undefined. */
function runningPort() {
  const { status, stdout } = compose(['port', 'gateway', '8080'], { encoding: 'utf8', stdio: ['ignore', 'pipe', 'ignore'] });
  return status === 0 ? stdout.trim().match(/:([1-9]\d*)$/)?.[1] : undefined;
}

/** The port the quick start was last started on, also while it is stopped, or undefined. */
function lastPort() {
  const quiet = { encoding: 'utf8', stdio: ['ignore', 'pipe', 'ignore'] };
  const id = compose(['ps', '--all', '--quiet', 'gateway'], quiet).stdout?.trim();
  if (!id) return undefined;
  const format = '{{range index .HostConfig.PortBindings "8080/tcp"}}{{.HostPort}}{{end}}';
  return spawnSync('docker', ['inspect', '--format', format, id], quiet).stdout?.trim() || undefined;
}

/** Whether nothing answers on the port and this machine lets us listen on it. */
async function portIsFree(port) {
  const answered = await new Promise((resolve) => {
    const socket = connect({ host: '127.0.0.1', port, timeout: 1000 });
    const done = (result) => () => { socket.destroy(); resolve(result); };
    socket.on('connect', done(true)).on('error', done(false)).on('timeout', done(false));
  });
  if (answered) return false;
  return new Promise((resolve) => {
    const server = createServer();
    server.on('error', () => resolve(false));
    server.listen({ host: '127.0.0.1', port }, () => server.close(() => resolve(true)));
  });
}

/** Runs Compose in the foreground and passes its exit code on. */
function run(args, port) {
  const { status } = compose(args, { stdio: 'inherit', env: { ...process.env, GREENGATEWAY_PORT: port } });
  process.exitCode = status ?? 1;
  return status === 0;
}

async function start(args) {
  let asked;
  if (args.length) {
    const [option, value] = args.length === 1 ? args[0].split('=') : args;
    if (option !== '--port' || args.length > 2) fail(`Unknown option "${args.join(' ')}".\n\n${USAGE}`);
    if (!/^[1-9]\d{0,4}$/.test(value ?? '') || Number(value) > 65535) fail('--port must be a number from 1 to 65535.');
    asked = value;
  }
  requireDocker();
  const port = asked ?? lastPort() ?? '8080';
  // Looked at before Compose starts anything, so that nothing is left half started.
  if (port !== runningPort() && !(await portIsFree(Number(port)))) {
    const other = port === '8090' ? '8091' : '8090';
    fail(`Port ${port} is not available: another program may be using it. Choose another one:\n\n  npx ai-gg --port ${other}`);
  }
  if (run(['run', '--rm', 'demo'], port)) {
    console.log('To stop it, run "npx ai-gg stop". To delete it and its data, run "npx ai-gg remove".');
  }
}

function token(args) {
  requireDocker();
  const port = runningPort();
  if (!port) fail('GreenGateway is not running. Start it with "npx ai-gg".');
  run(['run', '--rm', '--no-deps', 'demo', 'node', 'scripts/dev-token.mjs', ...args], port);
}

const [first = 'start', ...rest] = process.argv.slice(2);
const command = first.startsWith('--port') ? 'start' : first;
const args = command === first ? rest : [first, ...rest];

if (['--help', '-h', 'help'].includes(command)) {
  console.log(USAGE);
} else if (['--version', '-v'].includes(command)) {
  const { version } = JSON.parse(readFileSync(new URL('../package.json', import.meta.url), 'utf8'));
  const gateway = readFileSync(composeFile, 'utf8').match(/\/greengateway:([^}]+)}/)[1];
  console.log(`${version} (runs GreenGateway ${gateway})`);
} else if (command === 'start') {
  await start(args);
} else if (command === 'token') {
  token(args);
} else if (args.length || !['stop', 'remove'].includes(command)) {
  fail(`Unknown command "${[command, ...args].join(' ')}".\n\n${USAGE}`);
} else {
  requireDocker();
  if (run(command === 'stop' ? ['stop'] : ['down', '--volumes'], '8080') && command === 'remove') {
    console.log('Removed. The downloaded Docker images stay, so that a next start is quick.');
  }
}
