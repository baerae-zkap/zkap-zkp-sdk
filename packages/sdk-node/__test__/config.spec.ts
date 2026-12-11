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

it('a config number that is not a non-negative safe integer is rejected', (t) => {
  for (const k of [1.5, -1, Number.NaN, Number.POSITIVE_INFINITY, 2 ** 53]) {
    t.throws(() => bindings.generateAnchor({ ...CONFIG, k }, secrets(6)), { code: 'INVALID_INPUT' }, `k = ${k}`)
  }
  t.throws(() => bindings.generateAudHash({ ...CONFIG, maxAudLen: 155.5 }, ['a']), {
    code: 'INVALID_INPUT',
  })
})

it('limits above the caps are rejected', (t) => {
  t.throws(() => bindings.generateAudHash({ ...CONFIG, numAudienceLimit: 65 }, ['a']), {
    code: 'INVALID_INPUT',
  })
  t.throws(() => bindings.generateLeafHash({ ...CONFIG, maxIssLen: 1e12 }, 'i', 'AA=='), {
    code: 'INVALID_INPUT',
  })
})
