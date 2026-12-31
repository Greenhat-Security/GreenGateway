#!/usr/bin/env node
// Runs GreenGateway's quick start with Docker Compose. It installs nothing else.
import { spawnSync } from 'node:child_process';
import { readFileSync } from 'node:fs';
import { fileURLToPath } from 'node:url';

const USAGE = `Usage: ai-gg [command]

Runs GreenGateway in front of a sample API on this machine. Needs Docker.

  start    Start it, make a few sample calls and print a sign-in token (default).
           Run it again for a new token.
  stop     Stop it and keep its data.
  remove   Stop it and delete its data.

  --help, --version`;

const commands = {
  start: ['run', '--rm', 'demo'],
  stop: ['stop'],
  remove: ['down', '--volumes'],
};

function fail(message) {
  console.error(message);
  process.exit(1);
}

const [command = 'start', ...extra] = process.argv.slice(2);
if (['--help', '-h', 'help'].includes(command)) {
  console.log(USAGE);
  process.exit(0);
}
if (['--version', '-v'].includes(command)) {
  console.log(JSON.parse(readFileSync(new URL('../package.json', import.meta.url), 'utf8')).version);
  process.exit(0);
}
if (!Object.hasOwn(commands, command) || extra.length) fail(USAGE);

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

const composeFile = fileURLToPath(new URL('../quickstart/docker-compose.quickstart.yml', import.meta.url));
const { status } = spawnSync('docker', ['compose', '-f', composeFile, ...commands[command]], { stdio: 'inherit' });
if (command === 'start' && status === 0) {
  console.log('To stop it, run "npx ai-gg stop". To delete it and its data, run "npx ai-gg remove".');
}
process.exitCode = status ?? 1;
