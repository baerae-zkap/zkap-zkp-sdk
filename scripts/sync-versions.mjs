#!/usr/bin/env node
/**
 * sync-versions.mjs
 *
 * Synchronizes the version field across all published packages, the internal
 * package dependency references, and the matching workspace entries in
 * package-lock.json. The lockfile is edited in place rather than regenerated
 * with `npm install`, so the result does not depend on the machine it runs on
 * and needs nothing to be published first.
 *
 * Usage:
 *   node scripts/sync-versions.mjs <version>
 *   node scripts/sync-versions.mjs 0.2.0
 */

import { readFileSync, writeFileSync } from 'fs';
import { resolve, dirname } from 'path';
import { fileURLToPath } from 'url';

const __dirname = dirname(fileURLToPath(import.meta.url));
const root = resolve(__dirname, '..');

const version = process.argv[2];
if (!version) {
  console.error('Error: version argument required');
  console.error('Usage: node scripts/sync-versions.mjs <version>');
  process.exit(1);
}

if (!/^\d+\.\d+\.\d+(-[\w.]+)?$/.test(version)) {
  console.error(`Error: invalid version format: "${version}"`);
  console.error('Expected semver, e.g. 0.2.0 or 1.0.0-beta.1');
  process.exit(1);
}

const PLATFORM_PACKAGES = [
  'platform-packages/node-darwin-x64',
  'platform-packages/node-darwin-arm64',
  'platform-packages/node-linux-x64-gnu',
  'platform-packages/node-linux-x64-musl',
  'platform-packages/node-linux-arm64-gnu',
  'platform-packages/node-linux-arm64-musl',
];

const lockPath = resolve(root, 'package-lock.json');
const lockText = readFileSync(lockPath, 'utf8');
const lock = JSON.parse(lockText);

// The lock never references the platform packages: the release workflow adds
// sdk-node's optionalDependencies on them at publish time, because the release
// version of each is unpublished until then and npm cannot lock it.
if (lockText.includes('@baerae/zkap-zkp-node-')) {
  console.error('package-lock.json references @baerae/zkap-zkp-node-* platform packages — aborting.');
  console.error('Remove them from packages/sdk-node optionalDependencies and from the lock.');
  process.exit(1);
}

// Every registry (non-link) entry must keep version+integrity, else `npm ci`
// may fail. `includes` (not `startsWith`) so workspace-nested entries
// (packages/*/node_modules/...) are covered too.
const missing = Object.entries(lock.packages ?? {}).filter(
  ([name, entry]) =>
    name.includes('node_modules/') && !entry.link && (!entry.integrity || !entry.version),
);
if (missing.length > 0) {
  console.error(`package-lock.json is missing integrity for ${missing.length} entries — aborting:`);
  for (const [name] of missing) console.error(`  ${name}`);
  process.exit(1);
}

// Applies `updater` to the package.json and, for a workspace, to its lock
// entry, which mirrors the same version and dependency fields.
function updatePackageJson(relPath, updater) {
  const absPath = resolve(root, relPath, 'package.json');
  const raw = readFileSync(absPath, 'utf8');
  const pkg = JSON.parse(raw);
  const before = pkg.version;
  updater(pkg);
  writeFileSync(absPath, JSON.stringify(pkg, null, 2) + '\n');
  if (lock.packages[relPath]) updater(lock.packages[relPath]);
  console.log(`  ${relPath}/package.json  ${before} → ${pkg.version}`);
}

console.log(`\nSyncing all packages to version ${version}\n`);

// 1. Platform packages
for (const dir of PLATFORM_PACKAGES) {
  updatePackageJson(dir, (pkg) => {
    pkg.version = version;
  });
}

// 2. sdk-node
updatePackageJson('packages/sdk-node', (pkg) => {
  pkg.version = version;
});

// 3. sdk facade
updatePackageJson('packages/sdk', (pkg) => {
  pkg.version = version;
  for (const key of [
    '@baerae/zkap-zkp-node',
    '@baerae/zkap-zkp-wasm',
    '@baerae/zkap-zkp-react-native',
  ]) {
    if (pkg.peerDependencies?.[key]) {
      pkg.peerDependencies[key] = version;
    }
  }
});

// 4. sdk-wasm
updatePackageJson('packages/sdk-wasm', (pkg) => {
  pkg.version = version;
});

// 5. sdk-react-native
updatePackageJson('packages/sdk-react-native', (pkg) => {
  pkg.version = version;
});

writeFileSync(lockPath, JSON.stringify(lock, null, 2) + '\n');
console.log('  package-lock.json  workspace entries updated');

console.log('\nDone.\n');
