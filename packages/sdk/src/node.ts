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
import type {
  AnchorResult,
  AudHashResult,
  CircuitConfig,
  LoadReleaseOpts,
  LoadReleaseResult,
  PrepareProverResult,
  ProofOutput,
  ProofRequest,
  Secret,
  VerifyInput,
  VerifyOutput,
} from './types';

export * from './types';

/**
 * Poseidon over one or more field elements. An empty list is an error. The
 * hash does not bind the number of inputs: trailing zero elements are not
 * distinguished (`['5']` and `['5', '0']` hash alike), so fix the count for
 * each use and do not hash variable-length data with it.
 */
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

export async function prepareProver(
  manifestDir: string,
  witnessGenPath: string,
  witnessGenSidecarPath: string,
): Promise<PrepareProverResult> {
  return nativePrepareProver(manifestDir, witnessGenPath, witnessGenSidecarPath);
}

export async function prove(request: ProofRequest): Promise<ProofOutput> {
  return nativeProve(request);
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
  proof: VerifyInput,
): Promise<VerifyOutput> {
  return nativeVerify(manifestDir, proof);
}
