import {
  deriveSelector as nativeDeriveSelector,
  generateAnchor as nativeGenerateAnchor,
  generateAudHash as nativeGenerateAudHash,
  generateHash as nativeGenerateHash,
  generateLeafHash as nativeGenerateLeafHash,
  loadRelease as nativeLoadRelease,
  prepareProver as nativePrepareProver,
  prove as nativeProve,
  verify as nativeVerify,
} from '@baerae/zkap-zkp-node';
import { readFile } from 'node:fs/promises';
import { join } from 'node:path';
import { parseCircuitConfig } from './circuit-config';
import { withFormattedMerklePaths } from './merkle';
import type {
  AnchorResult,
  AudHashResult,
  CircuitConfig,
  JsProofOutput,
  LoadReleaseOpts,
  LoadReleaseResult,
  PrepareProverResult,
  ProofOutput,
  ProofRequest,
  Secret,
  VerifyOutput,
} from './types';

export * from './types';
export { formatMerklePathForCircuit } from './merkle';

export async function generateHash(messages: string[]): Promise<string> {
  return nativeGenerateHash(messages);
}

export async function generateAnchor(
  config: CircuitConfig,
  secrets: Secret[],
): Promise<AnchorResult> {
  return nativeGenerateAnchor(config, secrets);
}

export async function deriveSelector(
  config: CircuitConfig,
  secrets: Secret[],
  anchorEvaluations: string[],
): Promise<number[]> {
  return nativeDeriveSelector(config, secrets, anchorEvaluations);
}

export async function generateAudHash(
  config: CircuitConfig,
  audList: string[],
): Promise<AudHashResult> {
  return nativeGenerateAudHash(config, audList);
}

export async function generateLeafHash(
  config: CircuitConfig,
  iss: string,
  pkB64: string,
): Promise<string> {
  return nativeGenerateLeafHash(config, iss, pkB64);
}

/**
 * Resolve the witness-generator paths for `prove()`/`prepareProver()`.
 *
 * - Both omitted → co-located default (`<manifestDir>/witness_gen.wasm` +
 *   `<manifestDir>/witness_gen.json`).
 * - Both provided → use them verbatim.
 * - Exactly one provided → throw, since a half-specified pair is always a bug.
 */
export function resolveWitnessGenPaths(
  manifestDir: string,
  witnessGenPath?: string,
  witnessGenSidecarPath?: string,
): { wasmPath: string; sidecarPath: string } {
  const hasWasm = witnessGenPath !== undefined;
  const hasSidecar = witnessGenSidecarPath !== undefined;
  if (hasWasm !== hasSidecar) {
    throw new Error(
      '[zkap-zkp] witnessGenPath and witnessGenSidecarPath must be provided together, or both omitted to use the co-located default.',
    );
  }
  if (hasWasm && hasSidecar) {
    return { wasmPath: witnessGenPath!, sidecarPath: witnessGenSidecarPath! };
  }
  return {
    wasmPath: join(manifestDir, 'witness_gen.wasm'),
    sidecarPath: join(manifestDir, 'witness_gen.json'),
  };
}

export async function prepareProver(
  manifestDir: string,
  witnessGenPath?: string,
  witnessGenSidecarPath?: string,
): Promise<PrepareProverResult> {
  const { wasmPath, sidecarPath } = resolveWitnessGenPaths(
    manifestDir,
    witnessGenPath,
    witnessGenSidecarPath,
  );
  return nativePrepareProver(manifestDir, wasmPath, sidecarPath);
}

export async function prove(
  config: CircuitConfig,
  request: ProofRequest,
): Promise<ProofOutput> {
  const { wasmPath, sidecarPath } = resolveWitnessGenPaths(
    request.manifestDir,
    request.witnessGenPath,
    request.witnessGenSidecarPath,
  );
  return nativeProve(
    config,
    withFormattedMerklePaths({
      ...request,
      witnessGenPath: wasmPath,
      witnessGenSidecarPath: sidecarPath,
    }) as Parameters<typeof nativeProve>[1],
  );
}

export async function loadRelease(
  opts: LoadReleaseOpts,
): Promise<LoadReleaseResult> {
  return nativeLoadRelease(opts);
}

export async function loadCircuitConfig(
  manifestDir: string,
): Promise<CircuitConfig> {
  return parseCircuitConfig(
    await readFile(join(manifestDir, 'manifest.json'), 'utf8'),
    await readFile(join(manifestDir, 'config.json'), 'utf8'),
  );
}

export async function verify(
  manifestDir: string,
  proofOutput: ProofOutput,
): Promise<VerifyOutput> {
  return nativeVerify(manifestDir, proofOutput as JsProofOutput);
}
