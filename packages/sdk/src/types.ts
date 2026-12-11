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
   * Merkle authentication path as returned by the on-chain
   * `getMerklePath()` (bottom→root: `[leafSibling, inner_1, …, inner_top]`),
   * passed verbatim. `prove()` reorders it into the circuit's expected order
   * via `formatMerklePathForCircuit` — do NOT reorder it yourself.
   */
  merklePath: string[];
  merkleLeafIdx: number;
}

export interface JsProofRequest {
  manifestDir: string;
  /**
   * Absolute path to the app-fetched `witness_gen.wasm`, distributed
   * independently of the CRS bundle and verified against the sidecar
   * (`witnessGenSidecarPath`) + the CRS `ar1cs_blake3` before use.
   *
   * Optional at the facade boundary: when both `witnessGenPath` and
   * `witnessGenSidecarPath` are omitted, the runtime falls back to the
   * co-located default (`<manifestDir>/witness_gen.wasm` +
   * `<manifestDir>/witness_gen.json`). The native layer always receives
   * resolved, non-empty paths.
   */
  witnessGenPath?: string;
  /** Absolute path to the app-fetched `witness_gen.json` sidecar. */
  witnessGenSidecarPath?: string;
  random: string;
  hSignUserOp: string;
  anchor: string[];
  merkleRoot: string;
  credentials: JsProveCredential[];
}

export interface JsParallelProveComparison {
  sequentialProveMs: number;
  sequentialPeakRssMb?: number;
  sequentialPeakRssDeltaMb?: number;
  parallelProveMs: number;
  parallelPeakRssMb?: number;
  parallelPeakRssDeltaMb?: number;
  proveMsDelta: number;
  peakRssMbDelta?: number;
}

export interface JsProveTiming {
  loadMs: number;
  synthesizeMs: number;
  proveMs: number;
  totalMs: number;
  backend: string;
  proofMode: string;
  proofPeakRssMb?: number;
  proofPeakRssDeltaMb?: number;
  wasmInstantiateMs?: number;
  wasmCallMs?: number;
  witnessDeserializeMs?: number;
  parallelComparison?: JsParallelProveComparison;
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
  witnessGenWasmMs: number;
  preparedMs: number;
  wasmCompileMs: number;
}

export interface JsPrepareProverResult {
  loadMs: number;
  cached: boolean;
  timing?: JsPrepareProverTiming;
}

export interface JsLoadReleaseOpts {
  releaseDir: string;
  shape: string;
}

export interface JsLoadReleaseResult {
  stagedDir: string;
  manifestJson: string;
  shape: string;
  releaseSha: string;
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
export type ParallelProveComparison = JsParallelProveComparison;
export type PrepareProverResult = JsPrepareProverResult;
export type PrepareProverTiming = JsPrepareProverTiming;
export type LoadReleaseOpts = JsLoadReleaseOpts;
export type LoadReleaseResult = JsLoadReleaseResult;
export type VerifyOutput = JsVerifyOutput;

export interface ProofOutput {
  proofs: string[][];
  sharedInputs: string[];
  partialRhsList: string[];
  jwtExpList: string[];
  timing?: ProveTiming;
}
