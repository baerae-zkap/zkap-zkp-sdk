# `@baerae/zkap-zkp`

Node.js facade over `@baerae/zkap-zkp-node`. Install both:

```bash
npm install @baerae/zkap-zkp @baerae/zkap-zkp-node
```

`@baerae/zkap-zkp/node` is Promise-based; `@baerae/zkap-zkp/node-sync` is
synchronous. Both expose the hash helpers, `loadRelease`, `loadCircuitConfig`,
`prepareProver`, `prove` and `verify`.

```ts
import { loadRelease, prove } from '@baerae/zkap-zkp/node'

const release = await loadRelease({ releaseDir: '/path/to/flat-release', shape: '3-of-6', expected })
const proof = await prove({
  ...request,
  manifestDir: release.stagedDir,
  witnessGenPath: release.witnessGenPath!,
  witnessGenSidecarPath: release.witnessGenSidecarPath!,
})
```

```ts
import { generateHash } from '@baerae/zkap-zkp/node-sync'

const hash = generateHash(['0x1', '0x2'])
```

There is no root, browser or React Native entry point. Browsers use
`@baerae/zkap-zkp-wasm` and React Native apps use
`@baerae/zkap-zkp-react-native` directly.
