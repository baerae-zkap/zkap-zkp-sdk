# zkap-zkp SDK

Zero-Knowledge Proof SDK for Node.js, WebAssembly, and React Native, based on Groth16 (BLS12-381) and Poseidon hash.

## Packages

| Package | Platform | Install |
|---------|----------|---------|
| [`@baerae/zkap-zkp-node`](./packages/sdk-node) | Node.js | `npm install @baerae/zkap-zkp-node` |
| [`@baerae/zkap-zkp-wasm`](./packages/sdk-wasm) | Browser WebAssembly | `npm install @baerae/zkap-zkp-wasm` |
| [`@baerae/zkap-zkp-react-native`](./packages/sdk-react-native) | React Native | `npm install @baerae/zkap-zkp-react-native` |
| [`@baerae/zkap-zkp`](./packages/sdk) | Node.js facade (`/node`, `/node-sync`) | `npm install @baerae/zkap-zkp @baerae/zkap-zkp-node` |

Install the package for the runtime you run. `@baerae/zkap-zkp` is a thin
Node.js layer over `@baerae/zkap-zkp-node`: `@baerae/zkap-zkp/node` is
Promise-based and `@baerae/zkap-zkp/node-sync` is synchronous. It has no root,
browser or React Native entry point; browsers use `@baerae/zkap-zkp-wasm` and
React Native apps use `@baerae/zkap-zkp-react-native` directly.

## Capability Matrix

| API | Node.js | WASM | React Native | Notes |
|-----|---------|------|--------------|-------|
| `generateHash` | yes | yes | yes | Poseidon hash of a fixed number of field elements (trailing zeros are not distinguished) |
| `generateAudHash` | yes | yes | yes | Audience hash |
| `generateAnchor` | yes | yes | yes | Threshold anchor |
| `deriveSelector` | yes | yes | yes | Anchor slot selector |
| `generateLeafHash` | yes | yes | yes | Merkle leaf hash |
| `loadRelease` | yes | -- | -- | Stages a release bundle into `manifestDir` |
| `prove` | yes | -- | yes | Requires a staged release bundle |
| `verify` | yes | -- | -- | Groth16 verify against the bundle's `pvk.bin` |

> `prove` is not available in WASM due to memory constraints. Use Node.js (server-side) or React Native (on-device).

## Quick Start

```bash
npm install @baerae/zkap-zkp-node
```

```typescript
import { generateHash, generateAudHash, generateAnchor } from '@baerae/zkap-zkp-node';

const hash = generateHash(['0x1', '0x2']);

// Audience hash
const audResult = generateAudHash(config, ['my-audience']);

// Threshold anchor (requires exactly n secrets)
const anchor = generateAnchor(config, secrets);
```

For proving, stage a manifest-backed CRS bundle first:

```typescript
import { loadRelease, prove } from '@baerae/zkap-zkp-node';

const release = loadRelease({
  releaseDir: '/path/to/flat-release',
  shape: '3-of-6',
  expected: { sums: '<sha256 of 3-of-6-SHA256SUMS>', witnessGenJson: '<sha256 of witness_gen.json>' },
});
const result = prove({
  ...request,
  manifestDir: release.stagedDir,
  witnessGenPath: release.witnessGenPath!,
  witnessGenSidecarPath: release.witnessGenSidecarPath!,
});
```

## Quick Start -- Browser (WebAssembly)

```bash
npm install @baerae/zkap-zkp-wasm
```

```typescript
import initZkap, { generateHash, generateAnchor, generateAudHash } from '@baerae/zkap-zkp-wasm';

await initZkap(); // Initialize WASM module
const hash = generateHash(['0x1', '0x2']);
```

## Quick Start -- React Native (Expo)

```bash
npx expo install @baerae/zkap-zkp-react-native
```

```typescript
import { generateHash, generateAnchor, prove } from '@baerae/zkap-zkp-react-native';

// Hash functions (no setup required)
const hash = await generateHash(['0x1', '0x2']);

// Proving expects an app-accessible manifest directory containing the CRS bundle.
const result = await prove({
  ...request,
  manifest_dir: manifestDir,
  witness_gen_path: witnessGenPath,
  witness_gen_sidecar_path: witnessGenSidecarPath,
});
```

> Native binaries (iOS XCFramework, Android `.so`) are bundled in the package.

See the [React Native Guide](docs/REACT_NATIVE_GUIDE.md) for full setup instructions.

## Naming Conventions

Node.js and WASM take **camelCase** config fields and return camelCase
results. The React Native package keeps its historical snake_case config and
result shape (for example `h_aud_list`, `shared_inputs`).

| Node.js / WASM | React Native |
|-----------------|--------------|
| `maxJwtB64Len` | `max_jwt_b64_len` |
| `treeHeight` | `tree_height` |
| `numAudienceLimit` | `num_audience_limit` |
| `forbiddenString` | `forbidden_string` |

See the [API Reference](docs/API_REFERENCE.md) for full type definitions.

## Proving Bundle

The CRS/proving bundle is **not bundled in npm**. Serve the circuit release
bundle's flat prefixed layout from your own storage, copy it to a local
directory, and stage it with `loadRelease({ releaseDir, shape })`:

```text
<releaseDir>/
  3-of-6-manifest.json
  3-of-6-circuit.ar1cs
  3-of-6-pk.bin
  3-of-6-vk.bin
  3-of-6-pvk.bin
  3-of-6-Groth16Verifier.sol
  3-of-6-config.json
  3-of-6-SHA256SUMS
```

`loadRelease()` returns `{ stagedDir, manifestJson, shape, releaseSha }`. Pass
`stagedDir` as `manifestDir`. The witness generator (`witness_gen.wasm` + its
`witness_gen.json` sidecar) is distributed separately, and `prove()` requires
both paths. To pin the release, put the two files in `releaseDir` and call
`loadRelease({ releaseDir, shape, expected })`: it checks them, stages them and
also returns `witnessGenPath` and `witnessGenSidecarPath`. Pass those returned
paths to `prove()`.

## Documentation

- [API Reference](docs/API_REFERENCE.md) -- function signatures, types, and platform differences
- [React Native Guide](docs/REACT_NATIVE_GUIDE.md) -- installation, setup, and usage for Expo

## Development

```bash
# Build Node.js bindings
cargo build

# Run tests
cargo test

# Lint
cargo clippy --workspace -- -D warnings

# Build WASM
cd packages/sdk-wasm && wasm-pack build --target web

# Build the Node.js facade
cd packages/sdk && npm run build

# Run Node.js tests
cd packages/sdk-node && npm test
```

## Contributing

See [CONTRIBUTING.md](./CONTRIBUTING.md) for build setup, testing, and PR guidelines.

To report a security vulnerability, see [SECURITY.md](./SECURITY.md).

## License

Licensed under either of MIT License or Apache License 2.0, at your option.
