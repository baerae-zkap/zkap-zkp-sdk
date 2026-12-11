import { beforeEach, describe, expect, it, vi } from 'vitest';

const { nativeProve } = vi.hoisted(() => ({ nativeProve: vi.fn() }));

vi.mock('@baerae/zkap-zkp-node', () => ({
  prove: nativeProve,
  deriveSelector: vi.fn(),
  generateAnchor: vi.fn(),
  generateAudHash: vi.fn(),
  generateHash: vi.fn(),
  generateLeafHash: vi.fn(),
  loadRelease: vi.fn(),
  prepareProver: vi.fn(),
  verify: vi.fn(),
}));

import * as nodeFacade from '../src/node';
import * as nodeSyncFacade from '../src/node-sync';
import type { ProofRequest } from '../src/types';

// The on-chain `getMerklePath()` order: leaf sibling, then bottom to top.
// The native prover reorders it, so the facades must pass it through as is.
function onchainRequest(): ProofRequest {
  return {
    manifestDir: '/crs',
    witnessGenPath: '/wg/witness_gen.wasm',
    witnessGenSidecarPath: '/wg/witness_gen.json',
    random: '0x01',
    hSignUserOp: '0x02',
    anchor: ['0xa0', '0xa1'],
    merkleRoot: '0x03',
    credentials: [
      { jwt: 'jwtA', rsaModulusB64: 'modA', merklePath: ['SIB_A', 'A1', 'A2', 'A3'], merkleLeafIdx: 0 },
      { jwt: 'jwtB', rsaModulusB64: 'modB', merklePath: ['SIB_B', 'B1', 'B2', 'B3'], merkleLeafIdx: 1 },
    ],
  };
}

beforeEach(() => {
  nativeProve.mockReset().mockReturnValue({ proofs: [] });
});

describe('prove() facades', () => {
  it('node and node-sync hand the request to the native prover unchanged', async () => {
    await nodeFacade.prove(onchainRequest());
    nodeSyncFacade.prove(onchainRequest());

    expect(nativeProve).toHaveBeenCalledTimes(2);
    expect(nativeProve.mock.calls[0]).toEqual([onchainRequest()]);
    expect(nativeProve.mock.calls[1]).toEqual([onchainRequest()]);
  });
});
