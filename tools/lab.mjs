import assert from 'node:assert/strict';
import {spawnSync} from 'node:child_process';
import {readdirSync} from 'node:fs';
import {resolve} from 'node:path';

const crash = /segmentation fault|core dumped|uncaught target signal|bus error|fatal error:|panic:/i;
export const packages = ['capture-manager', 'luci-app-capture-manager', 'luci-i18n-capture-manager-zh-cn'];

export function stagePackages(lab, arch, folder = `dist/current/${arch}`) {
  assert.ok(['aarch64_generic', 'x86_64'].includes(arch), 'unsupported architecture');
  const files = packages.map(name => `${name}-0.2.4-r1.apk`);
  assert.deepEqual(readdirSync(folder).filter(name => name.endsWith('.apk')).sort(), files);
  const destination = '/tmp/test-packages';
  docker(['exec', lab, 'mkdir', destination]);
  for (const file of [...files, 'SHA256SUMS']) {
    docker(['cp', resolve(folder, file), `${lab}:${destination}/`]);
  }
  const run = (...args) => docker(['exec', '-w', destination, lab, ...args]);
  const digest = run('sha256sum', 'SHA256SUMS').split(' ')[0];
  assert.match(digest, /^[0-9a-f]{64}$/, `invalid ${arch} manifest`);
  console.log(run('sha256sum', '-c', 'SHA256SUMS'));
  console.log(run('sha256sum', ...files));
  return files.map(file => `${destination}/${file}`);
}

export function docker(args, input) {
  const result = spawnSync('docker', args, {input, encoding: 'utf8', timeout: 60000});
  if (result.error) throw result.error;
  if (result.stderr) process.stderr.write(result.stderr);
  const failure = crash.exec(result.stderr) || crash.exec(result.stdout);
  const output = result.stdout.trim();
  if (failure) {
    const cause = failure[0];
    const error = new Error(`docker ${args[0]} failed: ${cause}`);
    error.stdout = output;
    throw error;
  }
  if (result.status !== 0) {
    const error = new Error(`docker ${args[0]} failed: exit ${result.status}`);
    error.stdout = output;
    throw error;
  }
  return output;
}
