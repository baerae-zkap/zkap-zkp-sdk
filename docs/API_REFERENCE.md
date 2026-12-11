# API Reference

The SDK ships one package per runtime, plus a Node.js facade:

```bash
# Node.js: the facade (`/node` is Promise-based, `/node-sync` synchronous) over the native binding
npm install @baerae/zkap-zkp @baerae/zkap-zkp-node

# Browser/WebAssembly
npm install @baerae/zkap-zkp-wasm

# React Native
npx expo install @baerae/zkap-zkp-react-native
```

`@baerae/zkap-zkp` has only the `/node` and `/node-sync` entry points. Browser
and React Native code imports its runtime package directly.

## Platform Support

| Function | Node.js | WASM | React Native | Notes |
|----------|---------|------|--------------|-------|
| `generateHash` | yes | yes | yes | Poseidon hash |
| `generateAudHash` | yes | yes | yes | Audience hash |
| `generateAnchor` | yes | yes | yes | Threshold anchor |
| `deriveSelector` | yes | yes | yes | Anchor slot selector |
| `generateLeafHash` | yes | yes | yes | Merkle leaf hash |
| `loadRelease` | yes | -- | -- | Stages a flat release bundle |
| `loadCircuitConfig` | yes | -- | -- | Reads release `config.json` as camelCase config |
| `prove` | yes | -- | yes | Requires a staged release bundle |
| `verify` | yes | -- | -- | Groth16 verify against the bundle's `pvk.bin` |

> WASM cannot run `prove` due to memory constraints. Use Node.js (server-side) or React Native (on-device).

## Naming Conventions

Node.js and WASM take **camelCase** config fields and return camelCase
results. The React Native package keeps its historical snake_case config and
result shape (`aud_hashes`, `h_aud_list`, `shared_inputs`, ...).

| Node.js / WASM | React Native |
|-----------------|--------------|
| `maxJwtB64Len` | `max_jwt_b64_len` |
| `maxPayloadB64Len` | `max_payload_b64_len` |
| `treeHeight` | `tree_height` |
| `numAudienceLimit` | `num_audience_limit` |
| `forbiddenString` | `forbidden_string` |

All other field names (`n`, `k`, `claims`) are identical across platforms.

The `config.json` that ships in the circuit release bundle uses snake_case
fields. On Node.js, use `loadCircuitConfig(manifestDir)` from
`@baerae/zkap-zkp/node` after `loadRelease()`
instead of duplicating config constants in application code.

---

## CircuitConfig

Circuit parameters required by most functions. The config must match the configuration used during trusted setup (CRS generation).

### Node.js and WASM

```typescript
interface JsCircuitConfig {
  maxJwtB64Len: number;
  maxPayloadB64Len: number;
  maxAudLen: number;
  maxExpLen: number;
  maxIssLen: number;
  maxNonceLen: number;
  maxSubLen: number;
  n: number;               // Total number of credential slots
  k: number;               // Threshold (k-of-n)
  treeHeight: number;
  numAudienceLimit: number;
  claims: string[];
  forbiddenString: string;
}
```

### React Native

```typescript
interface CircuitConfig {
  max_jwt_b64_len: number;
  max_payload_b64_len: number;
  max_aud_len: number;
  max_exp_len: number;
  max_iss_len: number;
  max_nonce_len: number;
  max_sub_len: number;
  n: number;
  k: number;
  tree_height: number;
  num_audience_limit: number;
  claims: string[];
  forbidden_string: string;
}
```

### Example Config

```typescript
// Node.js / WASM (camelCase)
const config = {
  maxJwtB64Len: 1024,
  maxPayloadB64Len: 640,
  maxAudLen: 155,
  maxExpLen: 20,
  maxIssLen: 93,
  maxNonceLen: 93,
  maxSubLen: 93,
  n: 6,
  k: 3,
  treeHeight: 4,
  numAudienceLimit: 5,
  claims: ['aud', 'exp', 'iss', 'nonce', 'sub'],
  forbiddenString: 'forbidden',
};
```

---

## generateHash

Compute a Poseidon hash of one or more field-element strings.

**Input:** Array of hex (`0x...`) or decimal strings. An empty array throws.

**Output:** `0x`-prefixed hex string.

> The hash does not bind the number of inputs: trailing zero elements are not
> distinguished, so `generateHash(['5'])` equals `generateHash(['5', '0'])`.
> Fix the number of inputs for each use and do not hash variable-length data
> with it.

### Node.js

```typescript
import { generateHash } from '@baerae/zkap-zkp/node';

const hash = await generateHash(['0x1', '0x2', '0x3']);
// => '0x69067fa7b980b2339b080ff53d2df588f3f0b3ecc0e6c091cc96c3d7648616f4'
```

### WASM

```typescript
import initZkap, { generateHash } from '@baerae/zkap-zkp-wasm';

await initZkap();
const hash = generateHash(['0x1', '0x2', '0x3']);
```

### React Native

```typescript
import { generateHash } from '@baerae/zkap-zkp-react-native';

const hash = await generateHash(['0x1', '0x2', '0x3']);
```

---

## generateAudHash

Compute per-audience Poseidon hashes and a combined audience-list hash. Used to bind a proof to a set of allowed audiences.

**Input:** `CircuitConfig` + array of audience strings.

**Output:**

| Field | Type | Description |
|-------|------|-------------|
| `audHashes` | `string[]` | Per-slot hash (including padding slots, total = `numAudienceLimit`) |
| `hAudList` | `string` | Combined audience-list hash (`0x`-prefixed hex) |

React Native returns the same fields as `aud_hashes` and `h_aud_list`.

### Node.js

```typescript
import { generateAudHash } from '@baerae/zkap-zkp/node';

const result = await generateAudHash(config, ['client-a', 'client-b']);
console.log(result.hAudList);    // '0x...'
console.log(result.audHashes);   // ['0x...', '0x...', ...]
```

### WASM

```typescript
import initZkap, { generateAudHash } from '@baerae/zkap-zkp-wasm';

await initZkap();
const result = generateAudHash(config, ['client-a', 'client-b']);
```

### React Native

```typescript
import { generateAudHash } from '@baerae/zkap-zkp-react-native';

const result = await generateAudHash(config, ['client-a', 'client-b']);
console.log(result.h_aud_list);  // '0x...'
console.log(result.aud_hashes);  // ['0x...', '0x...', ...]
```

---

## generateLeafHash

Compute the Merkle leaf hash for an issuer + RSA public-key modulus. Used to build the issuer Merkle tree.

**Input:** `CircuitConfig` + issuer URL string + base64-encoded RSA public key modulus.

**Output:** `0x`-prefixed hex string (leaf field element).

### Node.js

```typescript
import { generateLeafHash } from '@baerae/zkap-zkp/node';

const leaf = await generateLeafHash(config, 'https://accounts.google.com', pkModulusB64);
```

### WASM

```typescript
import initZkap, { generateLeafHash } from '@baerae/zkap-zkp-wasm';

await initZkap();
const leaf = generateLeafHash(config, 'https://accounts.google.com', pkModulusB64);
```

### React Native

```typescript
import { generateLeafHash } from '@baerae/zkap-zkp-react-native';

const leaf = await generateLeafHash(config, 'https://accounts.google.com', pkModulusB64);
```

---

## generateAnchor

Generate a Poseidon threshold anchor from JWT credential secrets. The anchor binds a set of credential triples (sub, iss, aud) into a single polynomial commitment.

**Input:** `CircuitConfig` + array of `Secret` objects. The array length must equal `config.n`.

### Secret

```typescript
interface Secret {
  sub: string;
  iss: string;
  aud: string;
}
```

**Output:**

| Field | Type | Description |
|-------|------|-------------|
| `evaluations` | `string[]` | Anchor polynomial evaluation points (`0x`-prefixed hex) |

### Node.js

```typescript
import { generateAnchor } from '@baerae/zkap-zkp/node';

const secrets = Array.from({ length: config.n }, (_, i) => ({
  sub: `user-${i}`,
  iss: 'https://accounts.google.com',
  aud: 'my-client-id',
}));

const anchor = await generateAnchor(config, secrets);
console.log(anchor.evaluations); // ['0x...', '0x...', ...]
```

### WASM

```typescript
import initZkap, { generateAnchor } from '@baerae/zkap-zkp-wasm';

await initZkap();
const anchor = generateAnchor(config, secrets);
```

### React Native

```typescript
import { generateAnchor } from '@baerae/zkap-zkp-react-native';

const anchor = await generateAnchor(config, secrets);
```

---

## loadRelease

Stage the circuit release bundle's flat prefixed layout as a local
manifest-backed directory. Node.js only.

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

Every artifact is SHA256-checked against `<shape>-SHA256SUMS` before staging.
On unix the bundle is staged under `<os.tmpdir()>/zkap-release-<uid>/`, a
directory only the current user may open.

To pin the release, pass `expected` with the lowercase sha256 hex of
`<releaseDir>/<shape>-SHA256SUMS` and of `<releaseDir>/witness_gen.json`.
Place `witness_gen.wasm` and `witness_gen.json` in `releaseDir` as well.
`loadRelease` then checks both files in the read it uses, stages
`witness_gen.{wasm,json}` (the wasm checked against the sidecar's sha256, the
sidecar against the bundle's `ar1cs_blake3`) and returns their paths. Pass
`witnessGenPath` and `witnessGenSidecarPath` from the result to `prove()` and
`prepareProver()`; do not build them from `stagedDir`. Every file `prove()`
reads is then covered by the two pins, as long as you pass the returned
witness paths. A file that does not match throws
with `code` `RELEASE_PIN_MISMATCH`.

| Field | Type | Description |
|-------|------|-------------|
| `stagedDir` | `string` | Local manifest directory to pass as `manifestDir` |
| `manifestJson` | `string` | Raw staged manifest JSON |
| `shape` | `string` | Echoed release shape |
| `releaseSha` | `string` | First 16 hex chars of SHA256 of `<shape>-SHA256SUMS` |
| `witnessGenPath` | `string?` | Staged `witness_gen.wasm`, with `expected` |
| `witnessGenSidecarPath` | `string?` | Staged `witness_gen.json`, with `expected` |

```typescript
import { loadRelease, prove } from '@baerae/zkap-zkp/node';

const release = await loadRelease({
  releaseDir: '/path/to/flat-release',
  shape: '3-of-6',
  expected: { sums: '<sha256 of 3-of-6-SHA256SUMS>', witnessGenJson: '<sha256 of witness_gen.json>' },
});
const proof = await prove({
  ...request,
  manifestDir: release.stagedDir,
  witnessGenPath: release.witnessGenPath!,
  witnessGenSidecarPath: release.witnessGenSidecarPath!,
});
```

---

## loadCircuitConfig

`loadCircuitConfig(manifestDir)` reads `config.json` from a staged release
directory, verifies it against `manifest.json`, and returns the camelCase
`CircuitConfig`.

---

## prove

Generate Groth16 zero-knowledge proofs. **Not available in WASM.**

Requires a manifest-backed CRS/proving bundle on disk.

### ProveRequest

| Field | Type | Description |
|-------|------|-------------|
| `manifestDir` | `string` | Directory containing `manifest.json` and CRS artifacts |
| `credentials` | `ProveCredential[]` | JWT credentials (exactly `k` entries) |
| `merkleRoot` | `string` | Merkle root (hex or decimal field element) |
| `anchor` | `string[]` | Anchor polynomial evaluations (from `generateAnchor`) |
| `hSignUserOp` | `string` | Signed UserOperation hash |
| `random` | `string` | Random blinding value |
| `witnessGenPath` | `string` | Path to `witness_gen.wasm` |
| `witnessGenSidecarPath` | `string` | Path to its `witness_gen.json` sidecar |

### ProveResult / JsProofOutput

| Field | Type | Description |
|-------|------|-------------|
| `proofs` | `string[][]` | Per JWT, the on-chain verifier's `uint256[16]` as `0x` + 64-hex words: A.x, A.y, B.x.c0, B.x.c1, B.y.c0, B.y.c1, C.x, C.y, each Fp as (hi, lo) |
| `sharedInputs` | `string[]` | Public inputs shared across all JWTs, each `0x` + 64 hex digits |
| `partialRhsList` | `string[]` | `partial_rhs` per JWT, `0x` + 64 hex digits |
| `jwtExpList` | `string[]` | `jwt_exp` per JWT, `0x` + 64 hex digits |
| `timing` | `JsProveTiming` | Phase timing in milliseconds (Node.js only) |

React Native returns `proofs`, `shared_inputs`, `partial_rhs_list` and
`jwt_exp_list`, and takes the request in snake_case (`manifest_dir`,
`witness_gen_path`, ...).

### Node.js

```typescript
import { prove } from '@baerae/zkap-zkp/node';

const result = await prove({
  manifestDir: '/path/to/bundle',
  witnessGenPath: '/path/to/witness_gen.wasm',
  witnessGenSidecarPath: '/path/to/witness_gen.json',
  credentials: [...],
  merkleRoot: '...',
  anchor: anchor.evaluations,
  hSignUserOp: '...',
  random: '...',
});

console.log(result.proofs);        // Solidity-compatible proof arrays
console.log(result.sharedInputs);  // Shared public inputs
```

### React Native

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
console.log(result.shared_inputs);
```

---

## verify

Groth16-verify proofs from `prove` against the bundle's `pvk.bin`. Node.js only.

```typescript
import { verify } from '@baerae/zkap-zkp/node';

const { proofs, sharedInputs, partialRhsList, jwtExpList } = result;
const { results, allValid } = await verify(manifestDir, { proofs, sharedInputs, partialRhsList, jwtExpList });
```

Every proof word and public input is parsed before the bundle is loaded: an
empty batch, a non-canonical Fp, a point outside the BLS12-381 subgroup, or a
public input without `0x` or at or above `r` throws. The bundle is loaded once
per process and shared with `prove`.

---

## Error Handling

All functions throw on invalid input. Common error cases:

| Error | Cause |
|-------|-------|
| `release artifact <name>: expected <a>, got <b>` from `loadRelease` | A release artifact does not match `<shape>-SHA256SUMS` |
| `config.json SHA256 mismatch` | `config.json` no longer matches `manifest.json` |
| `RELEASE_PIN_MISMATCH` from `loadRelease` | `<shape>-SHA256SUMS` or `witness_gen.json` does not hash to `expected` |
| `refusing to stage into …` from `loadRelease` | The staging directory is a symlink, another user's, or open to group or others |
