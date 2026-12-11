import { createHash } from 'node:crypto';
import type { CircuitConfig } from './types';

const NUMBER_FIELDS = {
  maxJwtB64Len: 'max_jwt_b64_len',
  maxPayloadB64Len: 'max_payload_b64_len',
  maxAudLen: 'max_aud_len',
  maxExpLen: 'max_exp_len',
  maxIssLen: 'max_iss_len',
  maxNonceLen: 'max_nonce_len',
  maxSubLen: 'max_sub_len',
  n: 'n',
  k: 'k',
  treeHeight: 'tree_height',
  numAudienceLimit: 'num_audience_limit',
} as const;

/** A staged `config.json`, checked against the sha256 its `manifest.json` lists. */
export function parseCircuitConfig(manifestJson: string, configJson: string): CircuitConfig {
  const manifest = JSON.parse(manifestJson) as {
    artifacts?: Record<string, { path?: string; sha256?: string } | undefined>;
  };
  const expected = Object.values(manifest.artifacts ?? {})
    .find((artifact) => artifact?.path === 'config.json')
    ?.sha256?.toLowerCase();
  if (!expected) {
    throw new Error('[zkap-zkp] release manifest missing artifact config.json');
  }
  const actual = createHash('sha256').update(configJson).digest('hex');
  if (actual !== expected) {
    throw new Error(
      `[zkap-zkp] config.json SHA256 mismatch: expected ${expected}, got ${actual}`,
    );
  }

  const raw = JSON.parse(configJson) as Record<string, unknown>;
  const numbers = Object.fromEntries(
    Object.entries(NUMBER_FIELDS).map(([field, key]) => {
      const value = raw[key];
      if (typeof value !== 'number' || !Number.isFinite(value)) {
        throw new Error(`[zkap-zkp] invalid circuit config field ${key}`);
      }
      return [field, value];
    }),
  ) as Record<keyof typeof NUMBER_FIELDS, number>;
  const { claims, forbidden_string: forbiddenString } = raw;
  if (!Array.isArray(claims) || claims.some((claim) => typeof claim !== 'string')) {
    throw new Error('[zkap-zkp] invalid circuit config field claims');
  }
  if (typeof forbiddenString !== 'string') {
    throw new Error('[zkap-zkp] invalid circuit config field forbidden_string');
  }
  return { ...numbers, claims: [...claims], forbiddenString };
}
