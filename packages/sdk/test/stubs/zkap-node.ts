// Stands in for the native `@baerae/zkap-zkp-node` binding, which cannot load in a test process.
const notUsed = (name: string) => () => {
  throw new Error(`[test] @baerae/zkap-zkp-node.${name} is not stubbed`);
};

export const deriveSelector = notUsed('deriveSelector');
export const generateAnchor = notUsed('generateAnchor');
export const generateAudHash = notUsed('generateAudHash');
export const generateHash = notUsed('generateHash');
export const generateLeafHash = notUsed('generateLeafHash');
export const loadRelease = notUsed('loadRelease');
export const prepareProver = notUsed('prepareProver');
export const prove = notUsed('prove');
export const verify = notUsed('verify');
