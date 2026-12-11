/**
 * A config the host rules cannot use is an INVALID_INPUT error, not a panic
 * that aborts the process. Kept in its own file so ava's per-file worker
 * isolates an abort from the other suites.
 */

import test from 'ava'
import { existsSync } from 'node:fs'
import { resolve } from 'node:path'

const INDEX_JS = resolve(import.meta.dirname ?? __dirname, '..', 'index.js')
const binaryMissing = !existsSync(INDEX_JS)
const bindings = binaryMissing ? null : await import(INDEX_JS)
const it = binaryMissing ? test.skip : test

const CONFIG = {
  maxJwtB64Len: 960,
  maxPayloadB64Len: 832,
  maxAudLen: 155,
  maxExpLen: 20,
  maxIssLen: 93,
  maxNonceLen: 93,
  maxSubLen: 93,
  n: 6,
  k: 3,
  treeHeight: 5,
  numAudienceLimit: 6,
  claims: ['aud', 'exp', 'iss', 'nonce', 'sub'],
  forbiddenString: 'forbidden',
}
const SECRET = { sub: 's', iss: 'https://accounts.example.com', aud: 'a' }
const secrets = (n: number) => Array.from({ length: n }, () => SECRET)

it('k > n is rejected by generateAnchor and deriveSelector', (t) => {
  const cfg = { ...CONFIG, n: 2, k: 4 }
  t.throws(() => bindings.generateAnchor(cfg, secrets(2)), { code: 'INVALID_INPUT' })
  t.throws(() => bindings.deriveSelector(cfg, secrets(4), ['0']), { code: 'INVALID_INPUT' })
})

it('k = 0 is rejected by deriveSelector', (t) => {
  const cfg = { ...CONFIG, n: 3, k: 0 }
  t.throws(() => bindings.deriveSelector(cfg, [], ['0', '0', '0', '0']), { code: 'INVALID_INPUT' })
})

it('limits above 65536 are rejected', (t) => {
  t.throws(() => bindings.generateAudHash({ ...CONFIG, numAudienceLimit: 65_537 }, ['a']), {
    code: 'INVALID_INPUT',
  })
  t.throws(() => bindings.generateLeafHash({ ...CONFIG, maxIssLen: 1e12 }, 'i', 'AA=='), {
    code: 'INVALID_INPUT',
  })
})
