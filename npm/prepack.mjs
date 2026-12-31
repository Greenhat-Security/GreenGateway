// Fills the package before `npm pack` or `npm publish`: copies the quick start
// from the repository, so there is one copy to maintain.
import { cpSync, readFileSync, rmSync } from 'node:fs';
import { fileURLToPath } from 'node:url';

const here = (path) => fileURLToPath(new URL(path, import.meta.url));
const { version } = JSON.parse(readFileSync(here('package.json'), 'utf8'));
const compose = readFileSync(here('../docker-compose.quickstart.yml'), 'utf8');
if (!compose.includes(`/greengateway:${version}}`)) {
  throw new Error(`docker-compose.quickstart.yml does not run GreenGateway ${version}, the version in npm/package.json`);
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
