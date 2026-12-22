# Changelog

All notable changes to this project will be documented in this file.

The format is based on [Keep a Changelog](https://keepachangelog.com/en/1.0.0/).

## [Unreleased]

## [0.2.0] - 2026-12-22

First final release on BLS12-381, published under the npm `latest` dist-tag. The SDK
code is the same as `0.2.0-rc.3`. The sections for `0.2.0-rc.1` and `0.2.0-rc.3` below
list every change since `0.1.14`.

### Upgrading from 0.1.14

- **BREAKING: the SDK is BLS12-381 only.** Every host hash returns a new value and BN254 release bundles no longer load. Regenerate anchors, issuer-key Merkle leaves and roots, and audience hashes made with a BN254 SDK. An application that still uses a BN254 circuit or verifier must stay on `0.1.14`.
- **BREAKING: import the package for your runtime.** `@baerae/zkap-zkp` is now only the Node.js layer (`/node`, `/node-sync`). Browsers use `@baerae/zkap-zkp-wasm` and React Native apps use `@baerae/zkap-zkp-react-native`. The download helpers are gone: fetch and verify release bundles yourself, then stage them with `loadRelease`.
- **BREAKING: `prove` and `verify` have new inputs and outputs.** `prove` takes only the request, needs the witness generator paths and the Merkle path in on-chain order, and returns each proof as `uint256[16]`. `verify` takes the same words, and public inputs only as `0x` hex.

### Changed

- CI: the bootstrap workflow only claims a new package name on npm; it no longer publishes SDK code.

## [0.2.0-rc.3] - 2026-12-17

Second release candidate for 0.2.0, published under the npm `next` dist-tag.
Install it with the exact version: `npm install @baerae/zkap-zkp@0.2.0-rc.3`.
`0.2.0-rc.2` was tagged but never published to npm.

### Changed

- CI: the release workflow publishes the native binaries built by the develop push of the tagged commit instead of building them again.
- CI: the macOS and iOS builds run in two jobs instead of six. The supported platforms are the same.

### Fixed

- **`loadRelease` no longer requires `Groth16Verifier.sol` or `vk.bin`.** A release without either was refused with `per-shape SHA256SUMS missing entry for <name>`. The SDK used neither: proving reads `pk.bin` and verifying reads `pvk.bin`. Releases that still ship them load as before; they are not staged or checked.
- **`prove`, `prepareProver` and `verify` require only the `manifest.json` fields they read**: `ar1cs_blake3` and the `path` and `sha256` of each artifact. A manifest without `setup_provenance`, `toxic_waste_disclosure`, `build` or another descriptive field was refused. `loadRelease` still returns the whole `manifestJson`.

### Removed

- **BREAKING: `prepareProver`'s `timing.evmVerifierMs` and `timing.vkMs`.** They timed the checks of those two files. Rust: `Artifacts::evm_verifier` and `vk`, and `ArtifactLoadTiming::evm_verifier_ms` and `vk_ms`, are gone.
- **BREAKING: `loadRelease`'s `stagedDir` no longer holds `vk.bin` or `Groth16Verifier.sol`.** Read them from `releaseDir`. Staged directories are now named `zkap-release-v2-*`, so an older SDK on the same machine neither reuses nor deletes them.
- **BREAKING (Rust):** `Manifest` and `ArtifactEntry` keep only the fields the SDK reads, and `Shape`, `SetupProvenance`, `PtauRef`, `Phase2Attestation`, `ContributionPublicKeyJson`, `ToxicWasteDisclosure` and `BuildMetadata` are gone.

## [0.2.0-rc.1] - 2026-12-14

Release candidate for 0.2.0, published under the npm `next` dist-tag.
Install it with the exact version: `npm install @baerae/zkap-zkp@0.2.0-rc.1`.

### Changed

- CI: the release workflow publishes a release candidate (tag `vX.Y.Z-rc.N`, version `x.y.z-rc.N`) under the npm `next` dist-tag; `latest` stays on the last final release.

### Added

- **`loadRelease({ releaseDir, shape, expected })` pins a release.** `expected` holds the lowercase sha256 hex of `<shape>-SHA256SUMS` (`sums`) and of `witness_gen.json` (`witnessGenJson`). `loadRelease` checks both in the read it uses, throws `code: 'RELEASE_PIN_MISMATCH'` on a mismatch, and stages `witness_gen.{wasm,json}` in a directory of the staged bundle named for the `witness_gen.json` sha256, returning `witnessGenPath` and `witnessGenSidecarPath`, so two releases that share CRS sums but not a witness generator never overwrite each other's files. Since every staged artifact is checked against `SHA256SUMS` and the wasm against `witness_gen.json`, the two digests pin everything `prove` reads, as long as callers prove with the returned witness paths. Rust: `load_release(dir, shape, Option<&ReleasePins>)`, `LoadedRelease::witness_gen`.

### Removed

- **BREAKING: `@baerae/zkap-zkp` is a Node.js facade only.** The root (`@baerae/zkap-zkp`), `/wasm` and `/react-native` entry points are gone, and with them `downloadRelease`, `downloadWitnessGen`, `getCachedReleaseInfo`, `getCachedWitnessGenInfo`, `normalizeCircuitConfig`, `initZkap`, `UnsupportedPlatformError` and the download, cache and progress types. `/node` and `/node-sync` remain. Browsers import `@baerae/zkap-zkp-wasm` and React Native apps import `@baerae/zkap-zkp-react-native` directly. Fetch and verify release bundles with your own downloader, then stage them with `loadRelease`. The facade now peers only on `@baerae/zkap-zkp-node`, not on the wasm or React Native packages or `expo-file-system`.
- React Native: the Expo module sources (`ZkapSdkModule` for iOS and Android) and the old UniFFI Swift and Kotlin bindings beside them are deleted. The package never shipped them; it is a TurboModule and does not need `expo-modules-core`, so the docs no longer list it.
- **BREAKING: the throwing stubs are gone.** `@baerae/zkap-zkp-wasm` no longer exports `groth16Setup`, `prove` or `verify`, and `@baerae/zkap-zkp-react-native` no longer exports `groth16Setup` or `verify`. Each only threw `UNSUPPORTED_PLATFORM`.
- **BREAKING: dead `prove` and `prepareProver` timing fields.** `timing.backend` (always `"wasm"`), `timing.proofMode` (always `"facade-parallel"`), `timing.parallelComparison` (always absent) and its `JsParallelProveComparison` / `ParallelProveComparison` types, and `prepareProver`'s `timing.preparedMs` and `timing.witnessGenWasmMs` are gone. Rust: `ArtifactSet::witness_gen_wasm` (unchecked bytes nothing read) and `ArtifactLoadTiming::witness_gen_wasm_ms` are gone.
- Rust: `Manifest::signature` is gone. The SDK never checked it; whether a manifest belongs to a release is the caller's to decide, and `loadRelease` checks it against the release's `SHA256SUMS`. Manifests that still carry `signature` load as before. `ArtifactSet::load_unsigned` and `load_unsigned_with_timing` are renamed `load` and `load_with_timing`.

### Fixed

- **BREAKING: `generateHash([])` throws** (`INVALID_INPUT` in node and wasm) in every runtime instead of returning the hash of nothing. The hash itself is unchanged and, like the circuit's, does not bind the number of inputs: trailing zero elements are not distinguished (`['5']` and `['5', '0']` hash alike). Fix the count for each use and do not hash variable-length data with it.
- **Each release artifact is hash-checked and decoded from the same read.** `ArtifactSet` loading opened every file once to check its sha256 and again to decode it (`circuit.ar1cs` three times), so a file swapped in between was used unchecked. It now hashes while decoding and keeps the value only if the whole file matches the manifest. `circuit.ar1cs` is read into memory once for this; its trailer checksum and body hash come from the same bytes. Rust: `ArtifactError::ArcsFormat` is gone (an `.ar1cs` parse error is `Deserialize { what: "ar1cs" }`), and `HashMismatch.field` names the artifact (`pk`, `vk`, `pvk`, `ar1cs`, `circuit_config`, `evm_verifier`, or `ar1cs_blake3`).
- **A manifest artifact path must be a relative path to a regular file inside the bundle directory.** `ArtifactSet` loading (behind `prove`, `prepareProver` and `verify`) and the React Native `prepare_witness_inputs` opened whatever path `manifest.json` named, optional entries such as `evm_verifier` included: an absolute path, `..`, a symlink out of the bundle, or a FIFO that blocked the load. Each is now `ArtifactError::UnsafePath`; a symlink that stays inside the bundle still loads. Rust: `load_circuit_config(manifest, dir)` reads and hash-checks `config.json` alone.
- **`loadRelease` stages only into a directory the current user owns.** On unix staged bundles, their `.lock` and `.tmp` now live under `<os.tmpdir()>/zkap-release-<uid>/`, created with mode 0700. `loadRelease` refuses (`refusing to stage into …`) when that directory is a symlink, owned by another user or open to group or others, and stages again over a staged directory that group or others may open. On a shared `/tmp`, another user could pre-create the old `<tmp>/zkap-release-<sha>-<shape>` path. The staged path in `stagedDir` changes accordingly; other platforms keep `<os.tmpdir()>`.
- **`verify` throws on an empty batch.** With no proofs it returned `{ results: [], allValid: true }` and never parsed `sharedInputs`. It now parses every proof and public input before it loads the bundle, and throws on zero proofs.
- **`prove` reports the public inputs each proof was verified against**, taken from the proven assignment instead of the witness generator's separate `public_inputs` list, and fails when the two differ. It also fails on an empty batch (it returned empty shared inputs), on proofs whose shared inputs (indices 0, 1, 2, 3, 6, 7) differ, and on a circuit without exactly 8 public inputs (it panicked).
- **A bundle whose circuit, `pk.bin` or `pvk.bin` does not take exactly 8 public inputs is refused at load** (`ArtifactError::PublicInputCount`), and Rust `verify` returns an error unless it gets exactly 8 public inputs. Groth16 verification pairs inputs with the key's points without checking the count, so a 9th input was ignored and a missing 8th counted as 0, and `prove`'s own check after proving accepted a proof against such a `pk.bin`.
- **A `CircuitConfig` the host rules cannot use is now an error, not a crash.** `generateAnchor`, `deriveSelector`, `generateAudHash` and `generateLeafHash` reject a config unless `1 <= k <= n <= 16`, `1 <= numAudienceLimit <= 64` and every `max*Len <= 8192` (released circuits use at most 6 audience slots and 960 bytes). Node and wasm report it as `INVALID_INPUT`, and Node now also rejects a config number that is not a non-negative safe integer (`1.5`, `-1`, `NaN`), as wasm does, instead of truncating it. Before, `k > n` or `k = 0` panicked, which aborted a Node process, and an oversized limit allocated without bound. `generateAudHash` also hashes the padding value once for all unused slots.
- **BREAKING: `deriveSelector` now throws on an `anchorEvaluations` entry at or above the BLS12-381 scalar modulus `r`** in node, wasm and react-native alike. Node and wasm report it as `INVALID_INPUT`; react-native has no error codes and throws with the message `anchor_evaluations[i]: invalid field-element string: Value is not below the field modulus: <s>`, which all three share. The entry used to be reduced `mod r` and the selector search then ran against a different anchor than the caller sent, returning `NO_VALID_SELECTOR` or, for a crafted entry, a selector for an anchor the caller never had. The reference circuit parses anchor strings with its strict `hex_decimal_to_field`, which rejects `>= r`; the SDK's copy only had the reducing half under that name. `r - 1` is still the largest accepted value. The decimal branch is affected too: ark-ff 0.6's `Fr::from_str` reduces, so it was lax as well, and a decimal that is not digits-only (`-1`, `+1`, `1_0`, ` 1`) is now rejected on both branches instead of being accepted by one of them.
- `generateHash` keeps reducing `mod r`, which is deliberate and matches the circuit's `poseidon_hash`: hosts derive the JWT nonce from the raw 256-bit `userOpHash` that the contract binds as `userOpHash mod r`. Its only behavior change is that a non-digits-only decimal is now an error rather than silently accepted.

### Changed

- **BREAKING: `verify` takes public inputs only as the `0x` hex words `prove` emits.** An input without the `0x` prefix, or at or above the BLS12-381 scalar modulus `r`, throws instead of being read as hex or reduced `mod r`, as the on-chain verifier rejects it.
- **BREAKING: every `prove` takes the on-chain Merkle path.** The reorder from `getMerklePath()` order (leaf sibling, then bottom to top) to the circuit's order moved from the facade into the native prove request (`ProveCredential::new` in `zkap-zkp-core`), so `@baerae/zkap-zkp-node`, `@baerae/zkap-zkp-react-native` and the UniFFI entry points now apply it too. Callers of those packages that reordered the path themselves must stop. The facade behaves as before. `formatMerklePathForCircuit` and `withFormattedMerklePaths` are removed. Rust: `ProveCredential` fields are private; build it with `ProveCredential::new`.
- **BREAKING: `verify(manifestDir, proof)` takes only `{ proofs, sharedInputs, partialRhsList, jwtExpList }`** (`JsVerifyInput` / `VerifyInput`); `timing` is no longer required, and a whole `prove` output still works. `verify` now shares the bundle `prove` and `prepareProver` loaded in the process instead of reloading every artifact, `pk.bin` included, on each call. A bundle changed on disk after its first load is not re-read. The facade's `ProofOutput` is now the native `JsProofOutput`, so `timing` is always present.
- **BREAKING: `prove` takes only the request.** The ignored `config` argument is gone from `prove` in `@baerae/zkap-zkp-node`, `@baerae/zkap-zkp/node`, `@baerae/zkap-zkp/node-sync` and `@baerae/zkap-zkp-react-native`, and from the UniFFI `prove`, `prepare_witness_inputs`, `prove_from_witness_bundles` and `prove_from_witness_bundle_file`. The circuit numbers always came from the bundle's `config.json`.
- **BREAKING: witness generator paths are required.** `witnessGenPath` and `witnessGenSidecarPath` are required on the facade's `prove` request and in `prepareProver`; the `<manifestDir>/witness_gen.{wasm,json}` default and `resolveWitnessGenPaths` are gone. The native bindings already required both.
- **BREAKING: the SDK is BLS12-381 only.** Host hashing follows the reference circuit: field `F` is BLS12-381 Fr and Poseidon uses the `x5_255_3` constants. Every host hash (`generateHash`, `generateAnchor`, `deriveSelector`, `generateAudHash`, `generateLeafHash`) returns new values, and `prove`/`verify` load only BLS12-381 release bundles. BN254 bundles and BN254 `witness_gen.wasm` no longer load. Anchors (`hanchor`), issuer-key Merkle leaves and roots, and audience hashes made with a BN254 SDK must be regenerated: they do not match a BLS12-381 circuit or verifier.
- **BREAKING: `prove` returns each proof as the on-chain verifier's `uint256[16]`**: A.x, A.y, B.x.c0, B.x.c1, B.y.c0, B.y.c1, C.x, C.y, each 48-byte Fp left-padded to 64 bytes and split into (hi, lo) words, as `0x` + 64-hex strings. `verify` takes the same 16 words and throws on a non-canonical Fp or a point outside the BLS12-381 prime-order subgroup.
- `witness_gen.wasm` output must start with the `ZKWB` header and the BLS12-381 curve id. node and react-native reject other witness bytes before decoding.
- The SDK no longer depends on any circuit crate. Host hashing, the anchor and selector, and the Groth16 prove/verify façade live in the new `crates/core` (`zkap-zkp-core`), transcribed from the reference circuit with identical outputs and pinned by a known-answer test. The circuit reaches the SDK only as release files, and every circuit number still comes from the release `config.json`.

## [0.1.14] - 2026-07-23

### Added

- **`deriveSelector` is now available in the react-native runtime** (`@baerae/zkap-zkp-react-native`), closing the last runtime gap (node 0.1.11, wasm 0.1.13): the UniFFI crate exports `derive_selector(config, secrets, anchorEvaluations): number[]` with the same contract — the k-of-n slot selector (0/1 per slot) iff the presented raw secrets, in slot-ascending relative order, occupy some slot combination of the anchor. Wrong-length `anchorEvaluations` is rejected up front as a dimension mismatch (message parity with node/wasm; UniFFI errors carry no `code` field, so match on the stable message text). The facade `react-native` condition now calls the native module instead of throwing `UnsupportedPlatformError`. This enables on-device anchor membership self-checks immediately after anchor construction, which previously required round-tripping through the node or wasm runtime. The golden vectors (`golden/anchor-vectors.json`) are now also executed against the UniFFI surface (`crates/uniffi-bindings/src/anchor_golden_tests.rs`), so node/wasm/react-native contract drift fails `cargo test`.

## [0.1.13] - 2026-07-17

### Added

- **`deriveSelector` is now available in the browser wasm runtime** (`@baerae/zkap-zkp-wasm`), mirroring the Node NAPI binding added in 0.1.11: `deriveSelector(config, secrets, anchorEvaluations): number[]` returns the k-of-n slot selector (0/1 per slot) iff the presented raw secrets — in slot-ascending relative order — occupy some slot combination of the anchor. This enables client-side membership pre-checks against shuffled 3-of-6 anchors whose dummy preimages were discarded at registration. The facade re-exports it on `node`, `node-sync`, and `wasm` conditions; `react-native` throws `UnsupportedPlatformError` (native module does not expose it yet).
- **Machine-readable `error.code` on thrown errors** across `generateHash` / `generateAnchor` / `deriveSelector` / `generateAudHash` / `generateLeafHash` / `prove` in BOTH node and wasm runtimes: `NO_VALID_SELECTOR` (exhausted selector search — the anchor/JWT-set mismatch signal), `DIMENSION_MISMATCH` (secrets ≠ k / n, anchor evaluations ≠ n−k+1), `INVALID_INPUT` (field/claim parse failures, length violations). Unclassified errors keep the previous `GenericFailure` code. **Message strings are unchanged** — existing consumers matching the stable message text ("No valid selector found") keep working; `code` is additive. `prove()` classifies the witness-gen "no valid selector" report the same way, so proof workers can branch on `code` instead of message text.
- **`deriveSelector` rejects a wrong-length `anchorEvaluations` up front** with `DIMENSION_MISMATCH` in both runtimes. The rust core reports that case as an exhausted search ("No valid selector found"), which would mis-signal an identity mismatch.
- **Cross-runtime golden vectors** (`golden/anchor-vectors.json`, regenerate via `scripts/generate-anchor-golden.mjs`): anchor generation for the padToThree shapes (1/2/3 accounts in explicit 6-slot layouts), deriveSelector membership + negative cases (order swap, double quoting, empty identity, poisoned empty-identity anchor), audience hashes, and error codes — executed by both `packages/sdk-node/__test__/anchor-golden.spec.ts` and `packages/sdk-wasm/tests/anchor_golden.rs` so node/wasm contract drift (the 0.1.5-class quoting regression) fails CI.

### Changed

- **wasm: thrown values are now real `Error` instances** (with `message` and `code`) instead of raw strings. `err.message` now works; code that relied on `typeof err === 'string'` or exact `String(err)` equality (now `"Error: <msg>"`) must read `err.message`. The unsupported-platform stubs (`groth16Setup`/`prove`/`verify`) throw `code: 'UNSUPPORTED_PLATFORM'` with unchanged messages.

## [0.1.10] - 2026-06-12

### Fixed

- **React Native: `expo-file-system/legacy` is now imported with a string-literal specifier.** `loadExpoFileSystem` previously called `await import(...)` with a variable specifier, which Metro does not bundle (it only follows static string-literal `import()`/`require()`). The module was therefore omitted from the app bundle and the dynamic import failed at runtime, surfacing the misleading `require expo-file-system. Install it…` error even when `expo-file-system` was installed. The specifier is now inlined as the literal `'expo-file-system/legacy'`. Node/vitest behavior is unchanged. (`packages/sdk/src/react-native.ts`)
- **Build: added an ambient module declaration for `expo-file-system/legacy`.** The literal import above broke the tsup `.d.ts` build with `TS2307` because the SDK does not depend on `expo-file-system`, so TypeScript could not resolve the optional peer's types. A shorthand ambient declaration restores the dts build; the call site already narrows with an `ExpoFileSystem` cast. Type-only — runtime behavior unchanged. (`packages/sdk/src/expo-file-system-legacy.d.ts`)

## [0.1.9] - 2026-06-10

### Changed

- **BREAKING — `@baerae/zkap-zkp/node-sync` now formats the Merkle authentication path inside `prove()`**, matching the async `node` facade and `react-native`. The synchronous facade previously re-exported the native `prove` verbatim, so the on-chain `getMerklePath()` auth path reached the prover unformatted and failed the issuer-key Merkle-membership constraint (`InvalidProveRequest … issuer-key leaf is not a member of merkle_root`) unless the caller reordered it. Synchronous callers now pass the contract path verbatim; the SDK reorders it exactly once via `formatMerklePathForCircuit`. Any caller- or server-side reversal must be removed to avoid a double-reverse (which fails the same constraint). `node-sync` also re-exports `formatMerklePathForCircuit` / `withFormattedMerklePaths` to match `node`, so all proving facades (`node`, `node-sync`, `react-native`) return identical output for identical input.

## [0.1.8] - 2026-06-10

### Added

- **`downloadRelease` now reports progress and supports cancellation.** Callers can pass a progress callback (per-artifact byte progress via `buildArtifactProgress`) and an `AbortSignal`; a cached staged release is validated fully offline against its own `manifest.json` (`isStagedManifestValid` — every artifact's size and content SHA256 must match) instead of requiring a `SHA256SUMS` fetch.
- **`downloadWitnessGen` URL channel.** The witness generator (`witness_gen.wasm` + `witness_gen.json` sidecar) is fetched from witness-gen's own release channel; `prove()` defaults to the witness-gen artifacts co-located with the CRS release when no explicit paths are given.

### Changed

- **BREAKING — `witness_gen.wasm` is now an independent path + sidecar, not read from the signed CRS manifest.** zkap-circuit Phase 2 removed `manifest.artifacts.witness_gen`, so the app now supplies `witness_gen.wasm` + a `witness_gen.json` sidecar as separate local paths. Integrity (sha256) and compatibility (`compatible_ar1cs_blake3` vs the CRS `ar1cs_blake3`) are verified against the sidecar, fail-closed. `prepareProver(manifestDir, witnessGenPath, witnessGenSidecarPath)` (was 1-arg); `ProofRequest` / `JsProofRequest` / uniffi `ZkapProofRequest` gain required `witnessGenPath` + `witnessGenSidecarPath`. No back-compat window. Builds against the published `zkap-service` v0.1.1-rc.3 (sidecar schema + `load_witness_gen`).
- **BREAKING — the Merkle authentication path is now formatted inside `prove()`.** Callers pass the on-chain auth path verbatim; the SDK reorders it internally (the previous caller-side reversal must be removed to avoid a double-reverse).

## [0.1.7] - 2026-06-01

### Fixed

- **`@baerae/zkap-zkp-react-native` UniFFI bindings can no longer drift from the shipped native library.** The generated TypeScript/C++ bindings (`src/generated/`, `cpp/generated/`) are no longer committed; they are regenerated from the Rust crate at `prepack` (via `scripts/generate-rn-bindings.mjs`, which runs `uniffi-bindgen-react-native` from the crate directory) on every publish, so their embedded FFI checksums always match the bundled `ZkapZkp.xcframework`. In `0.1.6` the committed bindings had drifted: the P2 zkap-service façade changed the `prove` interface but the bindings were never regenerated, so the published TypeScript expected `prove` checksum `35511` while the shipped xcframework returned `59563` — breaking every on-device `prove()` with an `ApiChecksumMismatch` ("incompatible Uniffi versions") error.

### Changed

- **`@baerae/zkap-zkp-react-native` WKWebView witness runner now surfaces `error.message`.** The inline `fail()` handler posts `error.message` (in addition to `error.stack`) instead of only `error.stack`, so wasm witness-synthesis rejections report the actual constraint detail rather than just a stack trace.

## [0.1.6] - 2026-05-29

### Removed (BREAKING)

- **Dropped the SDK-enforced zkap-circuit commit pin.** Removed the `ZKAP_CIRCUIT_COMMIT` constant (TS + Rust), the `assertManifestCircuitCommit` / `validate_manifest_circuit_commit` checks, and the `expectedCircuitCommit` / `allowCircuitCommitMismatch` options on `downloadRelease` / `loadRelease`. The SDK no longer compares a release's `manifest.build.circuit_commit` against a hardcoded revision. Release artifacts are still integrity-checked against `<shape>-SHA256SUMS` (and the optional `expectedReleaseSha` pin); ensuring the served circuit release is compatible with the SDK is now the caller's responsibility.

### Fixed

- **`@baerae/zkap-zkp-react-native` now pins `uniffi-bindgen-react-native` to exactly `0.31.0-2`** (was `^0.31.0-2`). The shipped C++ bindings (`cpp/generated/zkap_uniffi_bindings.cpp`) call the `string_to_arraybuffer` / `arraybuffer_to_string` ubrn runtime symbols, which were renamed to `string_to_buffer` / `string_from_buffer` in `0.31.0-3`. The caret range allowed consumer fresh-installs to resolve `0.31.0-3`, breaking the Android/iOS native compile (and `android/CMakeLists.txt`'s `require.resolve('uniffi-bindgen-react-native/package.json')`, since `0.31.0-3` no longer exports `./package.json`). The monorepo lockfile already pinned `0.31.0-2`, so the break only surfaced for downstream consumers.

## [0.1.5] - 2026-05-29

The largest release since `0.1.0`: a unified multi-runtime facade, a native UniFFI/JSI React Native package, a prepared/native proving core, and release-bundle download & staging helpers.

### Added

- **Multi-runtime facade `@baerae/zkap-zkp`.** Public facade with `node`, `node-sync`, browser `wasm`, and `react-native` export conditions and a uniform Promise-based API. Re-exports `generateHash`, `generateLeafHash`, `generateAudHash`, `generateAnchor`, `prepareProver`, `prove`, `verify`, `downloadRelease`, `loadRelease`, `loadCircuitConfig`, `normalizeCircuitConfig`, `initZkap`, and `ZKAP_CIRCUIT_COMMIT`. Adds shared release-manifest validation, normalized camelCase `CircuitConfig` types, and typed error classes.
- **Native React Native package (`@baerae/zkap-zkp-react-native`).** Replaces the Expo module wrapper with a UniFFI/JSI binding: Android (Kotlin module/package, CMake, generated UniFFI C++/TS bindings) and iOS (podspec, Objective-C++ bridge, WKWebView witness-bridge, XCFramework build script) packaging, plus native artifact validation/rebuild scripts.
- **Prepared / native proving core.** New `crates/prover` crate stages flat zkap-circuit release bundles into manifest-compatible directories (`load_release` / `LoadedRelease`, `ReleaseError`). `prepareProver(manifestDir)` (`sdk-node`) pre-loads the artifact set so later `prove()` calls skip cold setup; `prove()` / `verify()` run through the `ark-ar1cs` / `zkap-service` `ArtifactSet`.
- **`downloadRelease({ baseUrl, shape, ... })`** (`sdk-node`, `sdk-react-native`): downloads a zkap-circuit flat release bundle from static hosting and stages it as a local `manifestDir`. Supports `expectedReleaseSha` pinning, cache reuse, progress callbacks, and custom networking through `fetch`.
- **`loadRelease({ releaseDir, shape })`** (`sdk-node`, re-exported from `@baerae/zkap-zkp`): ingests zkap-circuit's flat prefixed release bundle (e.g. `1-of-1-pk.bin`, `1-of-1-manifest.json`, `1-of-1-SHA256SUMS`) and produces a SHA-verified unprefixed staged directory under `os.tmpdir()/zkap-release-<sha>-<shape>/`. Output: `{ stagedDir, manifestJson, shape, releaseSha }`. Idempotent (warm-cache re-call < 2s), concurrent-safe (`fs2` exclusive lock + atomic rename). Pass `stagedDir` as `request.manifestDir` to `prove()` / `verify()`. Non-breaking — existing `manifestDir` API unchanged.
- **`loadCircuitConfig(manifestDir)` / `normalizeCircuitConfig(input)`**: read release `config.json`, verify it against `manifest.json`, and return the public facade camelCase `CircuitConfig`.

### Changed

- **`@baerae/zkap-zkp` no longer hard-depends on every runtime binding.** The compatibility facade now declares the runtime packages as optional peers, so installing the facade does not force Node, WebAssembly, and React Native bindings into every application. Consumers that use the facade must install `@baerae/zkap-zkp` plus exactly one matching runtime package.
- Repository URLs updated after the GitHub rename to `zkap-zkp-sdk`. README and `docs/` rewritten to document the facade model and release-backed SDK usage.

### Fixed

- **`verify` is now re-exported through `@baerae/zkap-zkp` facade.** Previously defined in `@baerae/zkap-zkp-node`'s `index.d.ts` but never re-exported through the public facade; this blocked consumers of the ADR-003 facade-only convention (e.g. `zkap-zkp-testbed/node-harness/`) from calling `verify()` without violating the lint rule.
- Release/publish ordering: the npm upgrade step is delayed until the release publish stage to avoid bootstrapping against not-yet-published versions.

### Removed

- `examples/browser` and `examples/node` directories removed from the repository.
- Expo module wiring (`expo-module.config.json`) removed from the React Native package as part of the native rewrite.

### CI / Tooling

- Packed consumer smoke tests (`scripts/smoke-packed-consumers.mjs`) and hardened release bootstrap validation. New verification scripts: `verify-node-platform-packages.mjs`, `check-rn-native-artifacts.mjs`, `check-rn-ios-runtime.mjs`.

### Notes

- **npm package names are unchanged from `0.1.4`.** A `-sdk-` infix rename was introduced mid-cycle and then reverted: the GitHub repository is `zkap-zkp-sdk`, but the published npm packages keep their original names (`@baerae/zkap-zkp-node`, `-wasm`, `-react-native`, and the `node-*` platform packages) so existing installs resolve correctly.
- **React Native is now a native module.** The UniFFI/JSI package requires a native rebuild (autolinking + pod install / Gradle); it is no longer a pure Expo JS module. Device builds and real-CRS proving were not exercised in CI.
- **Host limitation: `node-harness` `file:` install supports darwin-arm64 only in this iteration.** The `overrides` block in `zkap-zkp-testbed/node-harness/package.json` pins the napi platform package for darwin-arm64; other host arches (darwin-x64, linux-x64-gnu, linux-x64-musl) require additional overrides — tracked as a follow-up.

## [0.1.4] - 2026-04-15

A maintenance and documentation release: trimmed the dependency surface and shipped the first public, package-user-facing docs. No hashing/proving API changes.

### Added

- **`docs/API_REFERENCE.md`** — full type signatures, a platform support matrix, and code examples for all three packages.
- **`docs/REACT_NATIVE_GUIDE.md`** — installation, setup, and usage instructions for the React Native package.

### Changed

- README capability matrix: added the Core API / Utility API distinction, a React Native column, a naming-convention table, and a proving-key section. `CONTRIBUTING.md` no longer references the internal release-runbook path.

### Removed

- **`artifact-manager`** removed from `@baerae/zkap-zkp` (`sdk`) and `@baerae/zkap-zkp-react-native` (`sdk-react-native`).
- **`expo-crypto` and `expo-file-system`** removed from the React Native package's `peerDependencies`.
- Internal `docs/release-runbook.md` removed from the public `docs/` directory.

### Fixed

- **`@baerae/zkap-zkp` (`sdk`) test command.** `artifact-manager.spec.ts` was the only test in the facade package; after its removal `ava` failed with "Couldn't find any files to test". The test script is now a no-op (`sdk` is a pure re-export package). Unused `ava` and `swc` devDependencies were dropped.

## [0.1.3] - 2026-04-14

React Native UniFFI build and CI fixes following the `0.1.2` UniFFI rewrite.

### Fixed

- **(uniffi)** add mimalloc global allocator and fix iOS podspec paths.
- **(ios)** use a consistent binary name for the XCFramework simulator slice; iOS build script now uses the `zkap-uniffi-bindings` crate.
- **(ci)** add `CC` / `AR` env vars for Android NDK cross-compilation.
- **(sdk-react-native)** fix the Kotlin `message` property conflict in `ZkapException`.

## [0.1.2] - 2026-04-10

### Breaking Changes

- **`JsProofRequest` field split** (`sdk-node`, `sdk-wasm`, `sdk-react-native`): `anchor: string[]` removed; replaced by `anchorEvals: string[]` (polynomial evaluations) and `hanchor: string` (anchor chain hash)
- **`JsProofRequest` field rename** (`sdk-node`, `sdk-wasm`, `sdk-react-native`): `audList: string[]` renamed to `audHashList: string[]`; values must now be pre-hashed via `generateAudHash()`

### Removed

- `groth16Setup()` removed from `sdk-node` public API
- `verify()` removed from `sdk-node` public API
- `JsSetupOutput` type removed from `sdk-node`

### Added

- **React Native UniFFI support**: `sdk-react-native` rewritten using [UniFFI](https://mozilla.github.io/uniffi-rs/) with full Android (Kotlin) and iOS (Swift + XCFramework) bindings

### Changed

- **`sdk-wasm` default build target**: changed from `bundler` to `web`; use `npm run build:bundler` for the previous bundler target
- **`generateHash`, `generateLeafHash`, `generateAudHash`**: string encoding now handled inside `zkap-service`; external behavior is unchanged

## [0.1.1] - 2026-04-09

### Title: Solidity-Ready Proof Output

### Changed
- **`prove()` return format** (`sdk-node`, `sdk-react-native`): replaced binary-serialized proof and hex-encoded public inputs with Solidity-compatible decimal string arrays. The proof is now an 8-element array `[ax, ay, bx_c1, bx_c0, by_c1, by_c0, cx, cy]` and public inputs are split into three explicit fields: `sharedInputs`, `partialRhsList`, and `jwtExpList`

### Fixed
- **Zero field element handling**: `proof_to_solidity` now returns `"0"` for zero field elements, matching canonical Solidity trait behavior in zkap-circuit
- **Shared public inputs validation**: `split_public_inputs` now validates that shared indices `[0,1,2,3,6,7]` are identical across all JWT rows, returning an explicit error instead of silently producing incorrect values

### Security
- Pin `cargo-bins/cargo-binstall` to commit SHA (v1.17.9) in CI workflows — previously used `@main` branch reference
- Pin `addnab/docker-run-action` to commit SHA in CI workflows — previously used mutable `@v3` tag

## [0.1.0] - 2026-04-07

### Added
- `@baerae/zkap-zkp` — Node.js facade with full API (hash, anchor, prove, verify)
- `@baerae/zkap-zkp-node` — napi-rs native bindings (darwin-x64, darwin-arm64, linux-x64-gnu, linux-x64-musl)
- `@baerae/zkap-zkp-wasm` — WebAssembly bindings (hash functions only)
- `artifact-manager` — On-demand PK download from S3 with SHA256 verification and HTTP resume
- GitHub Actions workflows for multi-platform build and npm publish
