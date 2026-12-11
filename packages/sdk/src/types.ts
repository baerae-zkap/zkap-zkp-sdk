export interface JsSecret {
  sub: string;
  iss: string;
  aud: string;
}

export interface JsCircuitConfig {
  maxJwtB64Len: number;
  maxPayloadB64Len: number;
  maxAudLen: number;
  maxExpLen: number;
  maxIssLen: number;
  maxNonceLen: number;
  maxSubLen: number;
  n: number;
  k: number;
  treeHeight: number;
  numAudienceLimit: number;
  claims: string[];
  forbiddenString: string;
}

export interface JsAnchorResult {
  evaluations: string[];
}

export interface JsAudHashResult {
  audHashes: string[];
  hAudList: string;
}

export interface JsProveCredential {
  jwt: string;
  rsaModulusB64: string;
  /**
   * Issuer-key Merkle path as the on-chain `getMerklePath()` returns it
   * (leaf sibling first, then bottom to top). `prove()` reorders it for the
   * circuit; do not reorder it yourself.
   */
  merklePath: string[];
  merkleLeafIdx: number;
}

export interface JsProofRequest {
  manifestDir: string;
  /**
   * Path to `witness_gen.wasm`, verified against `witnessGenSidecarPath` and
   * the bundle's `ar1cs_blake3` before use.
   */
  witnessGenPath: string;
  /** Path to the `witness_gen.json` sidecar of `witnessGenPath`. */
  witnessGenSidecarPath: string;
  random: string;
  hSignUserOp: string;
  anchor: string[];
  merkleRoot: string;
  credentials: JsProveCredential[];
}

export interface JsProveTiming {
  loadMs: number;
  synthesizeMs: number;
  proveMs: number;
  totalMs: number;
  proofPeakRssMb?: number;
  proofPeakRssDeltaMb?: number;
  wasmInstantiateMs?: number;
  wasmCallMs?: number;
  witnessDeserializeMs?: number;
}

export interface JsProofOutput {
  proofs: string[][];
  sharedInputs: string[];
  partialRhsList: string[];
  jwtExpList: string[];
  timing: JsProveTiming;
}

export interface JsPrepareProverTiming {
  totalMs: number;
  manifestMs: number;
  artifactLoadMs: number;
  ar1CsMs: number;
  pkMs: number;
  vkMs: number;
  pvkMs: number;
  circuitConfigMs: number;
  evmVerifierMs: number;
  wasmCompileMs: number;
}

export interface JsPrepareProverResult {
  loadMs: number;
  cached: boolean;
  timing?: JsPrepareProverTiming;
}

export interface JsReleasePins {
  /** Lowercase sha256 hex of `<shape>-SHA256SUMS`. */
  sums: string;
  /** Lowercase sha256 hex of `witness_gen.json`. */
  witnessGenJson: string;
}

export interface JsLoadReleaseOpts {
  releaseDir: string;
  shape: string;
  /**
   * Digests that pin the release. With them the witness generator is staged
   * too, and a file that does not match throws with code `RELEASE_PIN_MISMATCH`.
   */
  expected?: JsReleasePins;
}

export interface JsLoadReleaseResult {
  stagedDir: string;
  manifestJson: string;
  shape: string;
  releaseSha: string;
  /** Staged `witness_gen.wasm`, when `expected` was given. */
  witnessGenPath?: string;
  /** Staged `witness_gen.json`, when `expected` was given. */
  witnessGenSidecarPath?: string;
}

export interface JsVerifyInput {
  proofs: string[][];
  sharedInputs: string[];
  partialRhsList: string[];
  jwtExpList: string[];
}

export interface JsVerifyOutput {
  results: boolean[];
  allValid: boolean;
}

export type Secret = JsSecret;
export type CircuitConfig = JsCircuitConfig;
export type AnchorResult = JsAnchorResult;
export type AudHashResult = JsAudHashResult;
export type ProveCredential = JsProveCredential;
export type ProofRequest = JsProofRequest;
export type ProveTiming = JsProveTiming;
export type PrepareProverResult = JsPrepareProverResult;
export type PrepareProverTiming = JsPrepareProverTiming;
export type ReleasePins = JsReleasePins;
export type LoadReleaseOpts = JsLoadReleaseOpts;
export type LoadReleaseResult = JsLoadReleaseResult;
export type VerifyInput = JsVerifyInput;
export type VerifyOutput = JsVerifyOutput;
export type ProofOutput = JsProofOutput;
