import { readFileSync } from 'node:fs';
import { join } from 'node:path';
import { parseCircuitConfig } from './circuit-config';
import type { CircuitConfig } from './types';

export type {
  AnchorResult,
  AudHashResult,
  CircuitConfig,
  LoadReleaseOpts,
  LoadReleaseResult,
  PrepareProverResult,
  PrepareProverTiming,
  ProofOutput,
  ProofRequest,
  ProveCredential,
  ProveTiming,
  ReleasePins,
  Secret,
  VerifyInput,
  VerifyOutput,
  JsAnchorResult,
  JsAudHashResult,
  JsCircuitConfig,
  JsLoadReleaseOpts,
  JsLoadReleaseResult,
  JsPrepareProverResult,
  JsPrepareProverTiming,
  JsProofOutput,
  JsProofRequest,
  JsProveCredential,
  JsProveTiming,
  JsReleasePins,
  JsSecret,
  JsVerifyInput,
  JsVerifyOutput,
} from './types';

export {
  deriveSelector,
  generateAnchor,
  generateAudHash,
  generateHash,
  generateLeafHash,
  loadRelease,
  prepareProver,
  prove,
  verify,
} from '@baerae/zkap-zkp-node';

export function loadCircuitConfig(manifestDir: string): CircuitConfig {
  return parseCircuitConfig(
    readFileSync(join(manifestDir, 'manifest.json'), 'utf8'),
    readFileSync(join(manifestDir, 'config.json'), 'utf8'),
  );
}
