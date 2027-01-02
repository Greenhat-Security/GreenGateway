// Runs before `npm pack` or `npm publish` of ai-gg and of greengateway, its
// second name. Copies the quick start from the repository, so there is one copy
// to maintain, and checks the versions.
import { cpSync, readFileSync, rmSync } from 'node:fs';
import { fileURLToPath } from 'node:url';

const here = (path) => fileURLToPath(new URL(path, import.meta.url));
const { version } = JSON.parse(readFileSync(here('package.json'), 'utf8'));
const compose = readFileSync(here('../docker-compose.quickstart.yml'), 'utf8');
// The package can have fixes of its own, so its last number may be
// ahead. A release candidate has the same version as the gateway's.
const gateway = compose.match(/\/greengateway:([^}]+)}/)[1];
const [major, minor, patch] = version.split('.');
const [gatewayMajor, gatewayMinor, gatewayPatch] = gateway.split('.');
const candidate = version.includes('-') || gateway.includes('-');
if ((candidate && version !== gateway) || major !== gatewayMajor || minor !== gatewayMinor || parseInt(patch, 10) < parseInt(gatewayPatch, 10)) {
  throw new Error(`npm/package.json has version ${version}, but docker-compose.quickstart.yml runs GreenGateway ${gateway}`);
}
const alias = JSON.parse(readFileSync(here('greengateway/package.json'), 'utf8'));
if (alias.version !== version || alias.dependencies['ai-gg'] !== version) {
  throw new Error(`npm/greengateway/package.json must have version ${version} and depend on ai-gg ${version}`);
}

rmSync(here('quickstart'), { recursive: true, force: true });
for (const file of [
  'docker-compose.quickstart.yml',
  'dev/echo-server.py',
  'dev/quickstart/policy.json',
  'dev/quickstart/tools.json',
  'scripts/dev-token.mjs',
  'scripts/init-dev-jwks.mjs',
  'scripts/quickstart-demo.mjs',
]) {
  cpSync(here(`../${file}`), here(`quickstart/${file}`));
}
cpSync(here('../LICENSE'), here('LICENSE'));
cpSync(here('../LICENSE'), here('greengateway/LICENSE'));
