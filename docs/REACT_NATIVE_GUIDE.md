# React Native Guide

Setup and usage guide for `@baerae/zkap-zkp-react-native` in React Native.

## Requirements

| Requirement | Minimum |
|-------------|---------|
| Expo SDK (if used) | 51+ |
| React Native | 0.74+ |
| iOS | 15.0+ |
| Android | API 24+ (NDK required) |

The package includes pre-built native binaries:
- iOS: XCFramework (arm64 device + x86_64/arm64 simulator)
- Android: `.so` libraries (arm64-v8a, x86_64)

## Installation

```bash
npx expo install @baerae/zkap-zkp-react-native
```

Without Expo:

```bash
npm install @baerae/zkap-zkp-react-native
```

### iOS Setup

```bash
cd ios && pod install
```

### Android Setup

No additional setup required. The native `.so` libraries are bundled in the package.

### Verify Installation

```typescript
import { generateHash } from '@baerae/zkap-zkp-react-native';

const hash = await generateHash(['0x1', '0x2']);
console.log(hash); // '0x...'
```

If this throws a native module error, ensure:
1. iOS: `pod install` has been run after installation
2. The app has been rebuilt (not just a JS reload)

## API Overview

All functions are **async** (they bridge to native Rust code via UniFFI).

| Function | Config required? | Description |
|----------|-----------------|-------------|
| `generateHash` | No | Poseidon hash of field elements |
| `generateAudHash` | Yes | Audience hash for proof binding |
| `generateLeafHash` | Yes | Merkle leaf hash (issuer + RSA key) |
| `generateAnchor` | Yes | Threshold anchor from credential secrets |
| `deriveSelector` | Yes | Anchor slot selector from `k` secrets |
| `prove` | No | Groth16 proof generation (reads the circuit config from the bundle) |

For full type signatures, see the [API Reference](API_REFERENCE.md).

## Config

The React Native package uses the historical snake_case config shape.

```typescript
import type { CircuitConfig } from '@baerae/zkap-zkp-react-native';

const config: CircuitConfig = {
  max_jwt_b64_len: 1024,
  max_payload_b64_len: 640,
  max_aud_len: 155,
  max_exp_len: 20,
  max_iss_len: 93,
  max_nonce_len: 93,
  max_sub_len: 93,
  n: 6,
  k: 3,
  tree_height: 4,
  num_audience_limit: 5,
  claims: ['aud', 'exp', 'iss', 'nonce', 'sub'],
  forbidden_string: 'forbidden',
};
```

## Hash Functions (No Setup Required)

These work immediately after installation with no proving key or network access:

```typescript
import {
  generateHash,
  generateAudHash,
  generateLeafHash,
  generateAnchor,
} from '@baerae/zkap-zkp-react-native';

// Poseidon hash
const hash = await generateHash(['0x1', '0x2', '0x3']);

// Audience hash
const audResult = await generateAudHash(config, ['my-audience']);
console.log(audResult.h_aud_list);   // combined hash
console.log(audResult.aud_hashes);   // per-slot hashes

// Merkle leaf hash
const leaf = await generateLeafHash(config, 'https://accounts.google.com', rsaPkB64);

// Threshold anchor (requires exactly n secrets)
const secrets = Array.from({ length: config.n }, (_, i) => ({
  sub: `user-${i}`,
  iss: 'https://accounts.google.com',
  aud: 'my-client-id',
}));
const anchor = await generateAnchor(config, secrets);
console.log(anchor.evaluations);
```

## Proof Generation

Proving requires a manifest-backed CRS/proving bundle on disk. The bundle is
not bundled in the npm package. With the direct React Native package, your app
is responsible for placing a validated bundle in app-accessible storage:

1. Serve or bundle a complete circuit release from a trusted source.
2. Copy/stage the unprefixed manifest directory into app-accessible storage.
3. Pass that directory as `manifest_dir`, and the local paths of
   `witness_gen.wasm` and its `witness_gen.json` sidecar as `witness_gen_path`
   and `witness_gen_sidecar_path`, to `prove()`.

```typescript
import { prove } from '@baerae/zkap-zkp-react-native';

const result = await prove({
  ...request,
  manifest_dir: manifestDir,
  witness_gen_path: witnessGenPath,
  witness_gen_sidecar_path: witnessGenSidecarPath,
});
```

The package does not download or cache release bundles. A proving bundle is
large (`pk.bin` alone is several hundred MB), so fetch it with your app's own
downloader, verify it against a release hash you trust, and keep it in
app-accessible storage.

For local device smoke tests without hosted release artifacts, copy a complete
staged release directory into app-accessible storage and pass that directory as
`manifest_dir`. It must contain the CRS artifacts of one release
(`manifest.json`, `circuit.ar1cs`, `pk.bin`, `vk.bin`, `pvk.bin`, `config.json`,
`Groth16Verifier.sol`). `witness_gen.wasm` and its `witness_gen.json` sidecar
ship in their own channel, must be compatible with that release's
`ar1cs_blake3`, and are passed by path, not read from `manifest_dir`.

```typescript
import { prove } from '@baerae/zkap-zkp-react-native';

const result = await prove({
  manifest_dir: '/path/to/bundle',
  witness_gen_path: '/path/to/witness_gen.wasm',
  witness_gen_sidecar_path: '/path/to/witness_gen.json',
  credentials: [...],
  merkle_root: '...',
  anchor: anchor.evaluations,
  h_sign_user_op: '...',
  random: '...',
});

console.log(result.proofs);            // Solidity-compatible proof arrays
console.log(result.shared_inputs);     // Public inputs shared across JWTs
console.log(result.partial_rhs_list);  // Per-JWT partial_rhs
console.log(result.jwt_exp_list);      // Per-JWT expiration
```

### Performance Notes

- Proof generation is CPU-intensive and runs on the native thread
- Expect 30-90 seconds on modern devices (varies by config and device)
- The UI thread remains responsive during proving

## Not in the React Native package

| Function | Status |
|----------|--------|
| `prepareProver()` | Node.js only; mobile proving loads artifacts inside `prove()`. |
| `loadRelease()` | Node.js only. |
| `loadCircuitConfig()` | Node.js only. |
| `verify()` | Node.js only. Mobile proofs are verified on-chain or server-side. |

## Troubleshooting

| Problem | Solution |
|---------|----------|
| `Cannot find native module 'ZkapReactNative'` | Rebuild the app (`npx expo run:ios` or `npx expo run:android`) |
| `prove()` fails with file not found | Ensure the manifest-backed bundle exists at `manifest_dir` |
| Slow proof generation | Expected. Groth16 proving is CPU-intensive on mobile. |
