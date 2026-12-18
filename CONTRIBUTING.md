# Contributing

## Prerequisites

- Rust (stable) — https://rustup.rs
- Node.js 18+
- wasm-pack — `cargo install wasm-pack`
- `@napi-rs/cli` — `npm install -g @napi-rs/cli`

## Building

```bash
# Node.js native bindings
cd packages/sdk-node && npm run build

# WebAssembly bindings
cd packages/sdk-wasm && npm run build
```

### iOS XCFramework (sdk-react-native)

The XCFramework is built by CI (`build-react-native.yml`). To build locally on macOS:

**Prerequisites**

```bash
rustup target add aarch64-apple-ios aarch64-apple-ios-sim x86_64-apple-ios
```

**Build**

```bash
bash scripts/build-ios-xcframework.sh
```

Output: `packages/sdk-react-native/ios/ZkapZkp.xcframework/`

After building, run `pod install` in your Expo project to link the framework.

## Testing

```bash
# Rust tests
cargo test

# Node.js tests (sdk-node)
cd packages/sdk-node && npm test

# WASM tests
cd packages/sdk-wasm && wasm-pack test --node
```

## Pull Requests

1. Fork the repository.
2. Create a branch: `git checkout -b feat/your-feature`
3. Run `cargo clippy --workspace -- -D warnings` and fix all warnings.
4. Run `cargo audit --ignore RUSTSEC-2025-0055` and verify no new advisories.
5. Run tests and ensure they pass.
6. Open a PR targeting the `develop` branch.

## Release

A release is one PR and a tag.

1. On a branch from `develop`, set the version everywhere:

   ```bash
   node scripts/sync-versions.mjs <version>
   # Example: node scripts/sync-versions.mjs 0.2.0
   ```

   This sets the version of the 10 publishable packages (6 Node platform packages and
   4 SDK packages), the `@baerae/zkap-zkp` peer dependency on `@baerae/zkap-zkp-node`, and
   the matching workspace entries in [`package-lock.json`](./package-lock.json). It edits
   the lockfile in place and never runs `npm install`; do not regenerate the lockfile for a
   release.
2. Move the `[Unreleased]` notes in [`CHANGELOG.md`](./CHANGELOG.md) under
   `## [<version>] - <date>`, and open the PR.
3. After it merges into `develop`, wait until `Build Node.js binaries` and `Build React Native`
   succeed on the merge commit. Re-run their failed jobs if a macOS runner was not available.
4. Tag the merge commit `v<version>` and push the tag. The tag runs
   [`.github/workflows/release.yml`](./.github/workflows/release.yml), the only way to
   publish. It publishes the binaries those two runs built and stops if either has no
   successful run for the commit.

A release candidate follows the same steps with version `x.y.z-rc.N` and tag `vx.y.z-rc.N`.
The workflow publishes it under the npm `next` dist-tag, so `latest` stays on the last final
release and only an install that names the rc version (or `@next`) gets it.

The Node platform packages (`@baerae/zkap-zkp-node-<platform>`) are not in
`packages/sdk-node/package.json` or the lockfile: each release version is unpublished until
the release runs, so npm cannot lock it. The release workflow adds all 6 at the release
version to sdk-node's `optionalDependencies` before the packed consumer smoke and
publish, and `node scripts/check-release-packages.mjs <version> --injected` checks the
result. Without `--injected` the script checks the committed state.

The workflow validates:

- all publishable package versions match the tag
- internal package dependency versions are synchronized
- each package version is newer than the npm `latest` tag, unless it is the first publish

Publish order is fixed:

- platform packages
- `@baerae/zkap-zkp-node`
- `@baerae/zkap-zkp-wasm`
- `@baerae/zkap-zkp-react-native`
- `@baerae/zkap-zkp`

Trusted publishing notes:

- All 10 packages are linked to the GitHub Actions trusted publisher (`release.yml`,
  environment `production`), so releases publish through OIDC without a token.

### Adding a new package

npm links a trusted publisher only to a package that already exists. Claim the name first with
[`.github/workflows/bootstrap-publish.yml`](./.github/workflows/bootstrap-publish.yml). It
publishes `0.0.0-bootstrap.0`, a placeholder with no code, under the `bootstrap` dist-tag.

1. Add the package to `release.yml` and `scripts/check-release-packages.mjs`.
2. Create a granular npm token that can publish to the `@baerae` scope, with a short expiry.
   Store it as `NPM_BOOTSTRAP_TOKEN` in the `npm-bootstrap` environment. That environment
   requires a reviewer and is separate from `production`.
3. Run Bootstrap Publish with the package name, first with `dry_run`, then without.
4. On npmjs.com, link the package to the trusted publisher: repository
   `baerae-zkap/zkap-zkp-sdk`, workflow `release.yml`, environment `production`.
   Publish a release within 2 days, or the link expires.
5. Delete `NPM_BOOTSTRAP_TOKEN` and revoke the token on npm.

## Commit Messages

Write commit messages in English.
