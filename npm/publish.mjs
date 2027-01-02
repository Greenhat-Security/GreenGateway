// Publishes packed packages in the order given, for .github/workflows/publish-npm.yml:
//
//   node npm/publish.mjs [--dry-run] ai-gg-X.Y.Z.tgz greengateway-X.Y.Z.tgz
//
// Skips a version that npm already has with the same contents, so that a failed
// run can be repeated, and refuses one that npm has with other contents.
import { execFileSync } from 'node:child_process';
import { createHash } from 'node:crypto';
import { readFileSync } from 'node:fs';
import { resolve } from 'node:path';

const files = process.argv.slice(2).filter((argument) => argument !== '--dry-run');
const dryRun = process.argv.includes('--dry-run');
if (!files.length) throw new Error('Name the packed packages to publish');

for (const file of files.map((name) => resolve(name))) {
  const manifest = JSON.parse(execFileSync('tar', ['-xzOf', file, 'package/package.json'], { encoding: 'utf8' }));
  const { name, version } = manifest;
  const response = await fetch(`https://registry.npmjs.org/${name}`, { headers: { 'cache-control': 'no-cache' } });
  if (!response.ok && response.status !== 404) throw new Error(`npm answered ${response.status} for ${name}`);
  const published = response.ok ? (await response.json()).versions?.[version] : undefined;
  if (published) {
    const integrity = `sha512-${createHash('sha512').update(readFileSync(file)).digest('base64')}`;
    if (published.dist.integrity === integrity) {
      console.log(`${name} ${version} is already on npm.`);
      continue;
    }
    const message = `npm already has another ${name} ${version}. Raise the version in npm/package.json and npm/greengateway/package.json.`;
    if (!dryRun) throw new Error(message);
    console.log(`::notice::${message}`);
    continue;
  }
  const tag = version.includes('-') ? 'next' : 'latest';
  console.log(`${dryRun ? 'Would publish' : 'Publishing'} ${name} ${version} with the tag ${tag}.`);
  execFileSync('npm', ['publish', file, '--tag', tag, '--access', 'public', ...(dryRun ? ['--dry-run'] : [])], { stdio: 'inherit' });
}
