/**
 * NAPI-level tests for the `prove(request)` surface.
 *
 * The Rust signature now takes a `manifestDir` and a structured
 * `credentials[]` array (one entry per JWT) instead of the legacy
 * `pkPath` + parallel arrays. Validation lives in the loader (manifest
 * SHA checks) and the prover adapter (shape gates on
 * `credentials.len() == k`, `merkle_path.len() == tree_height`, etc.).
 *
 * Categories:
 *   1. Wiring smoke         — load a real CRS bundle from
 *                             `ZKAP_PROOF_MANIFEST_DIR` and
 *                             call `prove()` with a placeholder request
 *                             that satisfies shape gates. The witness
 *                             layer rejects garbage, so the call must
 *                             return an Error — proving NAPI ↔
 *                             ArtifactSet ↔ adapter ↔ witness layer is
 *                             wired.
 *   2. Loader negatives     — nonexistent manifest dir, missing
 *                             manifest.json.
 *   3. Adapter shape gates  — wrong number of credentials, wrong
 *                             merkle_path length, leaf index out of
 *                             range.
 *   4. Happy path (opt-in)  — when `ZKAP_PROOF_FIXTURE_WASM_JSON`
 *                             points at a JSON file produced by the
 *                             fixture generator, run the full prove flow
 *                             and check structural invariants. The
 *                             fixture supplies the app-side witness
 *                             generator paths (`witnessGenPath` +
 *                             `witnessGenSidecarPath`) alongside the
 *                             CRS `manifestDir`; the staged CRS bundle no
 *                             longer carries `witness_gen.wasm`. The
 *                             happy-path test is `test.skip` when the
 *                             fixture is missing — opt-in so CI without a
 *                             built wasm doesn't fail.
 *
 * Run after building the native binary:
 *   npm run build:debug && npm test
 *
 * The same scenarios are duplicated in `../test-bdd/prove.spec.ts`
 * as a mocha + chai BDD-style specification for human-readable docs.
 */

import test from 'ava'
import { constants, cpSync, existsSync, mkdtempSync, readFileSync, rmSync, writeFileSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { join, resolve } from 'node:path'

// ---------------------------------------------------------------------------
// Guards
// ---------------------------------------------------------------------------
const PACKAGE_ROOT = resolve(import.meta.dirname ?? __dirname, '..')
const INDEX_JS = resolve(PACKAGE_ROOT, 'index.js')

const binaryMissing = !existsSync(INDEX_JS)
if (binaryMissing) {
  console.warn('[proof.spec.ts] Native binary not found; run `npm run build`. All tests skipped.')
}

const bindings = binaryMissing ? null : await import(INDEX_JS)
const prove = bindings?.prove
const verify = bindings?.verify

const it = binaryMissing ? test.skip : test

// ---------------------------------------------------------------------------
// Locate the smoke-test manifest dir
// ---------------------------------------------------------------------------
// Point ZKAP_PROOF_MANIFEST_DIR at a staged CRS bundle. Without it the
// placeholder below does not exist and the CRS-backed tests are skipped.
const DEFAULT_MANIFEST_DIR = resolve(PACKAGE_ROOT, '../../.release-bundle/1-of-1')
const MANIFEST_DIR = process.env['ZKAP_PROOF_MANIFEST_DIR'] ?? DEFAULT_MANIFEST_DIR

const manifestDirMissing =
  !existsSync(join(MANIFEST_DIR, 'manifest.json')) ||
  !existsSync(join(MANIFEST_DIR, 'pk.bin')) ||
  !existsSync(join(MANIFEST_DIR, 'circuit.ar1cs'))

if (manifestDirMissing && !binaryMissing) {
  console.warn(
    `[proof.spec.ts] CRS bundle not found at ${MANIFEST_DIR}; smoke + adapter-gate tests skipped.`,
  )
}

const itWithCrs = binaryMissing || manifestDirMissing ? test.skip : test

// witness_gen.{wasm,json}; ZKAP_WITNESS_GEN_DIR points at them, default beside the bundle.
const WITNESS_GEN_DIR = process.env['ZKAP_WITNESS_GEN_DIR'] ?? MANIFEST_DIR
const WITNESS_GEN = {
  witnessGenPath: join(WITNESS_GEN_DIR, 'witness_gen.wasm'),
  witnessGenSidecarPath: join(WITNESS_GEN_DIR, 'witness_gen.json'),
}

// Lazily read the circuit config from the bundle so the placeholder request
// matches the bundle's `n / k / tree_height`.
type CircuitParams = {
  maxJwtB64Len: number
  maxPayloadB64Len: number
  maxAudLen: number
  maxExpLen: number
  maxIssLen: number
  maxNonceLen: number
  maxSubLen: number
  n: number
  k: number
  treeHeight: number
  numAudienceLimit: number
  claims: string[]
  forbiddenString: string
}

const CONFIG: CircuitParams | null = manifestDirMissing
  ? null
  : (() => {
      const raw = JSON.parse(
        readFileSync(join(MANIFEST_DIR, 'config.json'), 'utf8'),
      ) as Record<string, unknown>
      return {
        maxJwtB64Len: raw.max_jwt_b64_len as number,
        maxPayloadB64Len: raw.max_payload_b64_len as number,
        maxAudLen: raw.max_aud_len as number,
        maxExpLen: raw.max_exp_len as number,
        maxIssLen: raw.max_iss_len as number,
        maxNonceLen: raw.max_nonce_len as number,
        maxSubLen: raw.max_sub_len as number,
        n: raw.n as number,
        k: raw.k as number,
        treeHeight: raw.tree_height as number,
        numAudienceLimit: raw.num_audience_limit as number,
        claims: raw.claims as string[],
        forbiddenString: raw.forbidden_string as string,
      }
    })()

// ---------------------------------------------------------------------------
// Placeholder fixture builders
// ---------------------------------------------------------------------------
// Mirrors `crates/service/tests/native_prove_e2e.rs::placeholder_prove_request`:
// shape-valid garbage. The adapter accepts it long enough to reach (or
// fail just before) the witness layer.

const ZERO_FE = '0x00'

/** 256-byte RSA modulus (all 0xAA) base64-encoded. */
const PLACEHOLDER_RSA_MODULUS_B64 = Buffer.alloc(256, 0xaa).toString('base64')

/**
 * `header.payload.signature` — header `{"alg":"RS256","typ":"JWT"}`,
 * payload with `aud/iss/sub/exp`, signature 256 × 0xAA. Junk content,
 * length-valid.
 */
function placeholderJwt(): string {
  const header = Buffer.from('{"alg":"RS256","typ":"JWT"}').toString('base64url')
  const payload = Buffer.from('{"aud":"a","iss":"i","sub":"s","exp":1700000000}').toString(
    'base64url',
  )
  const sig = Buffer.alloc(256, 0xaa).toString('base64url')
  return `${header}.${payload}.${sig}`
}

function placeholderRequest(cfg: CircuitParams) {
  const k = cfg.k
  const anchorLen = cfg.n - cfg.k + 1
  const th = cfg.treeHeight

  return {
    manifestDir: MANIFEST_DIR,
    ...WITNESS_GEN,
    random: ZERO_FE,
    hSignUserOp: ZERO_FE,
    anchor: Array.from({ length: anchorLen }, () => ZERO_FE),
    merkleRoot: ZERO_FE,
    credentials: Array.from({ length: k }, () => ({
      jwt: placeholderJwt(),
      rsaModulusB64: PLACEHOLDER_RSA_MODULUS_B64,
      merklePath: Array.from({ length: th }, () => ZERO_FE),
      merkleLeafIdx: 0,
    })),
  }
}

// ---------------------------------------------------------------------------
// 1. Wiring smoke
// ---------------------------------------------------------------------------

itWithCrs(
  'prove: wiring smoke — real manifest dir + placeholder request rejected by witness/adapter',
  (t) => {
    t.timeout(120_000)
    t.truthy(CONFIG)
    const req = placeholderRequest(CONFIG!)
    // The release witness wasm or request adapter returns Err on garbage
    // input; the binding maps that to a thrown Error. We don't care
    // which downstream layer rejects, only that the load → adapter →
    // witness pipeline is wired
    // and the failure surfaces as an exception (not a panic, not a
    // success).
    const err = t.throws(() => prove(req), { instanceOf: Error })
    t.truthy(err?.message, 'error must carry a non-empty message')
  },
)

// ---------------------------------------------------------------------------
// 2. Loader negatives
// ---------------------------------------------------------------------------

it('prove: nonexistent manifest dir throws', (t) => {
  const req = {
    manifestDir: '/tmp/zkap-this-path-does-not-exist',
    ...WITNESS_GEN,
    random: ZERO_FE,
    hSignUserOp: ZERO_FE,
    anchor: [ZERO_FE],
    merkleRoot: ZERO_FE,
    credentials: [
      {
        jwt: placeholderJwt(),
        rsaModulusB64: PLACEHOLDER_RSA_MODULUS_B64,
        merklePath: [ZERO_FE],
        merkleLeafIdx: 0,
      },
    ],
  }
  t.throws(() => prove(req), { instanceOf: Error })
})

it('prove: manifest dir missing manifest.json throws', (t) => {
  const emptyDir = mkdtempSync(join(tmpdir(), 'zkap-empty-manifest-'))
  const req = {
    manifestDir: emptyDir,
    ...WITNESS_GEN,
    random: ZERO_FE,
    hSignUserOp: ZERO_FE,
    anchor: [ZERO_FE],
    merkleRoot: ZERO_FE,
    credentials: [
      {
        jwt: placeholderJwt(),
        rsaModulusB64: PLACEHOLDER_RSA_MODULUS_B64,
        merklePath: [ZERO_FE],
        merkleLeafIdx: 0,
      },
    ],
  }
  t.throws(() => prove(req), { instanceOf: Error })
})

it('prove: manifest dir with malformed manifest.json throws', (t) => {
  const dir = mkdtempSync(join(tmpdir(), 'zkap-bad-manifest-'))
  writeFileSync(join(dir, 'manifest.json'), '{ not valid json')
  const req = {
    manifestDir: dir,
    ...WITNESS_GEN,
    random: ZERO_FE,
    hSignUserOp: ZERO_FE,
    anchor: [ZERO_FE],
    merkleRoot: ZERO_FE,
    credentials: [
      {
        jwt: placeholderJwt(),
        rsaModulusB64: PLACEHOLDER_RSA_MODULUS_B64,
        merklePath: [ZERO_FE],
        merkleLeafIdx: 0,
      },
    ],
  }
  t.throws(() => prove(req), { instanceOf: Error })
})

// ---------------------------------------------------------------------------
// 3. Adapter shape gates (require a real manifest dir to get past loader)
// ---------------------------------------------------------------------------

itWithCrs('prove: wrong number of credentials throws (credentials.len != k)', (t) => {
  const cfg = CONFIG!
  const req = placeholderRequest(cfg)
  req.credentials = [...req.credentials, ...req.credentials] // 2x → mismatch
  t.throws(() => prove(req), { instanceOf: Error })
})

itWithCrs('prove: wrong merkle_path length throws (path.len != tree_height)', (t) => {
  const cfg = CONFIG!
  const req = placeholderRequest(cfg)
  // truncate every credential's merkle_path
  req.credentials = req.credentials.map((c) => ({ ...c, merklePath: c.merklePath.slice(0, -1) }))
  t.throws(() => prove(req), { instanceOf: Error })
})

itWithCrs('prove: merkle_leaf_idx out of range throws', (t) => {
  const cfg = CONFIG!
  const req = placeholderRequest(cfg)
  // 2^tree_height is the exclusive upper bound; pick something safely past it.
  const oob = Math.min(Number.MAX_SAFE_INTEGER, 2 ** Math.min(cfg.treeHeight, 30) + 1)
  req.credentials = req.credentials.map((c) => ({ ...c, merkleLeafIdx: oob }))
  t.throws(() => prove(req), { instanceOf: Error })
})

itWithCrs('verify: an empty batch is an error, whatever its shared inputs', (t) => {
  for (const sharedInputs of [Array(6).fill(ZERO_FE), ['not-hex', 'x', 'x', 'x', 'x', 'x']]) {
    const empty = { proofs: [], sharedInputs, partialRhsList: [], jwtExpList: [] }
    t.throws(() => verify(MANIFEST_DIR, empty), { instanceOf: Error })
  }
})

// ---------------------------------------------------------------------------
// 4. Happy path (opt-in, fixture-driven, release witness wasm)
// ---------------------------------------------------------------------------
//
// Drop a JSON file at the path given by ZKAP_PROOF_FIXTURE_WASM_JSON with
// shape:
//   {
//     "manifestDir":           "<abs path to a CRS-only staged bundle>",
//     "witnessGenPath":        "<abs path to witness_gen.wasm>",
//     "witnessGenSidecarPath": "<abs path to witness_gen.json>",
//     "config":                { ... JsCircuitConfig fields ... },
//     "request":               { ... JsProofRequest fields without
//                                    manifestDir / witnessGenPath /
//                                    witnessGenSidecarPath ... }
//   }
// `config.n / .k / .treeHeight` must match `manifestDir`'s `config.json`.
//
// The CRS staged bundle no longer carries `witness_gen.wasm`; the witness
// generator is supplied via `witnessGenPath` + `witnessGenSidecarPath`,
// whose sha256/compatibility gates live in the Rust `load_witness_gen`
// layer (covered by Rust unit tests + an e2e). The happy-path test
// `test.skip`'s when its fixture is missing.

type ProofFixture = {
  manifestDir: string
  witnessGenPath: string
  witnessGenSidecarPath: string
  config: CircuitParams
  request: Omit<ReturnType<typeof placeholderRequest>, 'manifestDir'>
}

function runHappyPath(t: import('ava').ExecutionContext, fixturePath: string): void {
  t.timeout(600_000)
  const fixture = JSON.parse(readFileSync(fixturePath, 'utf8')) as ProofFixture

  const req = {
    ...fixture.request,
    manifestDir: fixture.manifestDir,
    witnessGenPath: fixture.witnessGenPath,
    witnessGenSidecarPath: fixture.witnessGenSidecarPath,
  }
  const out = prove(req)

  const k = fixture.config.k
  t.true(Array.isArray(out.proofs), 'proofs is an array')
  t.is(out.proofs.length, k, 'one proof per credential')
  for (const p of out.proofs) {
    t.is(p.length, 16, 'each proof is the 16-word on-chain uint256[16]')
  }
  t.is(out.sharedInputs.length, 6, 'six shared public inputs')
  t.is(out.partialRhsList.length, k, 'partial_rhs per credential')
  t.is(out.jwtExpList.length, k, 'jwt_exp per credential')

  // Cryptographic check: every proof must verify against the bundle's
  // PreparedVerifyingKey. Tampering coverage lives in the dedicated
  // negative test below so this stays focused on the happy path.
  const v = verify(fixture.manifestDir, out)
  t.is(v.results.length, k, 'one verdict per proof')
  for (const ok of v.results) t.true(ok, 'proof must verify against pvk')
  t.true(v.allValid, 'allValid must be true for an honest proof bundle')
}

// NOTE: the legacy "prove: fixture without witness_gen.wasm is rejected"
// test (and its ZKAP_PROOF_FIXTURE_JSON scaffolding) has been removed.
// Under the new contract `witness_gen.wasm` is never part of the CRS
// manifest — the integrity (sha256) + compatibility (`compatible_ar1cs_blake3`)
// gates moved into the Rust `load_witness_gen` layer against the
// `witness_gen.json` sidecar, and are covered by Rust unit tests + an e2e.
// There is therefore no JS-observable "missing-wasm" rejection to assert.

// — Wasm synthesize path (happy path) —
const WASM_FIXTURE_PATH = process.env['ZKAP_PROOF_FIXTURE_WASM_JSON']
const wasmFixtureMissing = !WASM_FIXTURE_PATH || !existsSync(WASM_FIXTURE_PATH)

if (WASM_FIXTURE_PATH && wasmFixtureMissing) {
  console.warn(
    `[proof.spec.ts] ZKAP_PROOF_FIXTURE_WASM_JSON=${WASM_FIXTURE_PATH} not found; wasm happy path skipped.`,
  )
}

const itHappyWasm = binaryMissing || wasmFixtureMissing ? test.skip : test

itHappyWasm(
  'prove: fixture (wasm synthesize) produces a structurally valid proof bundle',
  (t) => runHappyPath(t, WASM_FIXTURE_PATH!),
)

// — Negative cryptographic check: tampering breaks verification —
const itTamper = binaryMissing || wasmFixtureMissing ? test.skip : test

itTamper('verify: rejects a proof whose shared `hanchor` was tampered with', (t) => {
  t.timeout(600_000)
  const fixture = JSON.parse(readFileSync(WASM_FIXTURE_PATH!, 'utf8')) as ProofFixture
  const req = {
    ...fixture.request,
    manifestDir: fixture.manifestDir,
    witnessGenPath: fixture.witnessGenPath,
    witnessGenSidecarPath: fixture.witnessGenSidecarPath,
  }
  const out = prove(req)

  // Control: untampered out must verify.
  t.true(verify(fixture.manifestDir, out).allValid, 'control: honest proof must verify')

  // Flip one nibble of the first shared public input (`hanchor`) and
  // re-verify. The proof was bound to the original `hanchor`, so the
  // pairing equation must reject.
  const sharedInputsTampered = [...out.sharedInputs]
  const orig = sharedInputsTampered[0]
  const flipped = orig.slice(0, -1) + (orig.at(-1) === '0' ? '1' : '0')
  sharedInputsTampered[0] = flipped
  const tampered = { ...out, sharedInputs: sharedInputsTampered }

  const v = verify(fixture.manifestDir, tampered)
  t.false(v.allValid, 'tampered hanchor must drop allValid to false')
  for (const ok of v.results) t.false(ok, 'every proof bound to the tampered hanchor must reject')
})

// — verify takes the four proof arrays and reuses the bundle prove loaded —
itTamper('verify: takes the proof arrays alone and reuses the bundle prove loaded', (t) => {
  t.timeout(600_000)
  const fixture = JSON.parse(readFileSync(WASM_FIXTURE_PATH!, 'utf8')) as ProofFixture
  const dir = mkdtempSync(join(tmpdir(), 'zkap-bundle-copy-'))
  cpSync(fixture.manifestDir, dir, { recursive: true, mode: constants.COPYFILE_FICLONE })
  const out = prove({
    ...fixture.request,
    manifestDir: dir,
    witnessGenPath: fixture.witnessGenPath,
    witnessGenSidecarPath: fixture.witnessGenSidecarPath,
  })
  rmSync(join(dir, 'pk.bin'))
  rmSync(join(dir, 'pvk.bin'))
  const { proofs, sharedInputs, partialRhsList, jwtExpList } = out
  t.true(verify(dir, { proofs, sharedInputs, partialRhsList, jwtExpList }).allValid)
  rmSync(dir, { recursive: true, force: true })
})

// — Malformed proof points: `verify` must reject them, as the on-chain verifier does —
itTamper('verify: rejects an off-subgroup point and a non-canonical x + p coordinate', (t) => {
  t.timeout(600_000)
  const fixture = JSON.parse(readFileSync(WASM_FIXTURE_PATH!, 'utf8')) as ProofFixture
  const out = prove({
    ...fixture.request,
    manifestDir: fixture.manifestDir,
    witnessGenPath: fixture.witnessGenPath,
    witnessGenSidecarPath: fixture.witnessGenSidecarPath,
  })
  const word = (v: bigint) => '0x' + v.toString(16).padStart(64, '0')
  const fpWords = (v: bigint) => [word(v >> 256n), word(v & ((1n << 256n) - 1n))]
  /** `out` with proof 0's words starting at `at` replaced. */
  const withWords = (at: number, words: string[]) => {
    const p = [...out.proofs[0]]
    p.splice(at, words.length, ...words)
    return { ...out, proofs: [p, ...out.proofs.slice(1)] }
  }
  // (4, y) is on BLS12-381 G1 but outside the r-order subgroup.
  const offSubgroupG1 = [
    ...fpWords(4n),
    ...fpWords(0x0a989badd40d6212b33cffc3f3763e9bc760f988c9926b26da9dd85e928483446346b8ed00e1de5d5ea93e354abe706cn),
  ]
  t.throws(() => verify(fixture.manifestDir, withWords(0, offSubgroupG1)), { message: /subgroup/ })
  const P = 0x1a0111ea397fe69a4b1ba7b6434bacd764774b84f38512bf6730d2a0f6b0f6241eabfffeb153ffffb9feffffffffaaabn
  const ax = (BigInt(out.proofs[0][0]) << 256n) | BigInt(out.proofs[0][1])
  t.throws(() => verify(fixture.manifestDir, withWords(0, fpWords(ax + P))), { message: /canonical Fp/ })
})

// — Non-canonical public input: `verify` must reject x + r, as the on-chain verifier does —
itTamper('verify: rejects a public input encoded as x + r', (t) => {
  t.timeout(600_000)
  const fixture = JSON.parse(readFileSync(WASM_FIXTURE_PATH!, 'utf8')) as ProofFixture
  const out = prove({
    ...fixture.request,
    manifestDir: fixture.manifestDir,
    witnessGenPath: fixture.witnessGenPath,
    witnessGenSidecarPath: fixture.witnessGenSidecarPath,
  })
  const R = 0x73eda753299d7d483339d80809a1d80553bda402fffe5bfeffffffff00000001n
  const plusR = '0x' + (BigInt(out.sharedInputs[0]) + R).toString(16).padStart(64, '0')
  t.throws(() => verify(fixture.manifestDir, { ...out, sharedInputs: [plusR, ...out.sharedInputs.slice(1)] }), {
    message: /canonical Fr/,
  })
})

// — A public input must be the 0x word `prove` emits, not bare digits read as hex —
itTamper('verify: rejects a public input without the 0x prefix', (t) => {
  t.timeout(600_000)
  const fixture = JSON.parse(readFileSync(WASM_FIXTURE_PATH!, 'utf8')) as ProofFixture
  const out = prove({
    ...fixture.request,
    manifestDir: fixture.manifestDir,
    witnessGenPath: fixture.witnessGenPath,
    witnessGenSidecarPath: fixture.witnessGenSidecarPath,
  })
  const bare = out.sharedInputs[0].slice(2)
  t.throws(() => verify(fixture.manifestDir, { ...out, sharedInputs: [bare, ...out.sharedInputs.slice(1)] }), {
    message: /not a 0x hex word/,
  })
})
