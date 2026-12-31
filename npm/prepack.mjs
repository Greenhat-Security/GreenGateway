// Runs before `npm pack` or `npm publish` of ai-gg and of greengateway, its
// second name. Copies the quick start from the repository, so there is one copy
// to maintain, and checks that every version is the same.
import { cpSync, readFileSync, rmSync } from 'node:fs';
import { fileURLToPath } from 'node:url';

const here = (path) => fileURLToPath(new URL(path, import.meta.url));
const { version } = JSON.parse(readFileSync(here('package.json'), 'utf8'));
const compose = readFileSync(here('../docker-compose.quickstart.yml'), 'utf8');
if (!compose.includes(`/greengateway:${version}}`)) {
  throw new Error(`docker-compose.quickstart.yml does not run GreenGateway ${version}, the version in npm/package.json`);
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
