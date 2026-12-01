import assert from 'node:assert/strict';
import { spawnSync } from 'node:child_process';
import { createHash } from 'node:crypto';
import { mkdtemp, readFile, readdir, writeFile } from 'node:fs/promises';
import { tmpdir } from 'node:os';
import { basename, dirname, join, resolve, sep } from 'node:path';

const [oldRootArg, newRootArg, oldAttestArg, newAttestArg, outputArg] = process.argv.slice(2);
if (!outputArg || process.argv.length !== 7) throw new Error('Expected old artifact, new artifact, old attestations, new attestations, output');
const oldRoot = resolve(oldRootArg), newRoot = resolve(newRootArg);
const oldAttest = resolve(oldAttestArg), newAttest = resolve(newAttestArg);
const work = await mkdtemp(join(tmpdir(), 'miragemesh-real-upgrade-'));
const run = (file, args) => {
  const child = spawnSync(file, args, { encoding: 'utf8', timeout: 180000, maxBuffer: 8 * 1024 * 1024 });
  assert.equal(child.status, 0, child.stderr || child.error?.message || 'command failed');
  return JSON.parse(child.stdout);
};
const oldVersion = JSON.parse(await readFile(join(oldRoot, 'package.json'), 'utf8')).version;
const newVersion = JSON.parse(await readFile(join(newRoot, 'package.json'), 'utf8')).version;
assert.equal(oldVersion, '0.0.1');
assert.equal(newVersion, '1.0.0');
const oldName = 'miragemesh-0.0.1-linux-amd64';
const newName = 'miragemesh-1.0.0-linux-amd64';
const attest = (dir, name) => ['--manifest', join(dir, name + '.release.json'), '--signature', join(dir, name + '.release.sig.json'), '--trusted-key', join(dir, 'release-ed25519.pub')];
const seed = run(join(oldRoot, 'dist/verification/reference-workflow'), [join(work, 'reference')]);
assert.ok(seed.result.restore_equivalent);
const state = resolve(seed.runtime.state_dir), segments = resolve(seed.runtime.segments_dir);
assert.ok(state.startsWith(work + sep) && segments.startsWith(work + sep));
const files = async root => {
  const values = {};
  const walk = async (path, relative = '') => {
    for (const entry of (await readdir(path, {withFileTypes:true})).sort((a,b)=>a.name.localeCompare(b.name))) {
      const name = relative + entry.name;
      if (entry.isDirectory()) await walk(join(path, entry.name), name + '/');
      else if (entry.isFile()) values[name] = createHash('sha256').update(await readFile(join(path, entry.name))).digest('hex');
      else throw new Error('Unexpected state entry');
    }
  };
  await walk(root);
  return values;
};
const before = {state:await files(state),segments:await files(segments)};
assert.ok(before.state['manifest.json'] && Object.keys(before.segments).length > 0);
const prefix = join(work, 'installed');
const install = (root, name, attestDir, action) => run(process.execPath, [join(root, 'scripts/install-release.mjs'), action, '--artifact', root, '--prefix', prefix, '--data-dir', state, ...attest(attestDir,name)]);
const original = install(oldRoot, oldName, oldAttest, 'install');
assert.equal(original.version, oldVersion);
const upgraded = install(newRoot, newName, newAttest, 'upgrade');
assert.equal(upgraded.version, newVersion);
assert.equal(upgraded.previous, oldName);
assert.deepEqual({state:await files(state),segments:await files(segments)},before);
const rolled = run(process.execPath, [join(newRoot, 'scripts/install-release.mjs'), 'rollback', '--prefix', prefix, '--trusted-key', join(oldAttest,'release-ed25519.pub')]);
assert.equal(rolled.version, oldVersion);
assert.equal(rolled.highest_revision, 2);
assert.deepEqual({state:await files(state),segments:await files(segments)},before);
const repeated = install(newRoot, newName, newAttest, 'upgrade');
assert.equal(repeated.version,newVersion);
assert.deepEqual({state:await files(state),segments:await files(segments)},before);
const proof = run(process.execPath,[join(prefix,'releases',newName,'scripts/verify-installed-release.mjs'),join(work,'new-runtime.json')]);
assert.ok(proof.passed && proof.restart_restore);
await writeFile(resolve(outputArg),JSON.stringify({schema_version:1,passed:true,old_version:oldVersion,new_version:newVersion,upgrade:upgraded.status,rollback:rolled.status,reupgrade:repeated.status,accepted_data_unchanged:true,actual_new_runtime_passed:true,old_manifest_sha256:before.state['manifest.json'],old_segments:Object.keys(before.segments).length},null,2)+'\n');
