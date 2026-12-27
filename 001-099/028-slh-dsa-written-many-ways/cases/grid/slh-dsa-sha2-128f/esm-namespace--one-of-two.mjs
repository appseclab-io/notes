import * as crypto from 'node:crypto';

// Make an SLH-DSA key pair. ES module, namespace import. One of two names, by a flag the run leaves unset.
export function run(_input, fallback) {
  return crypto.generateKeyPairSync(fallback ? 'slh-dsa-sha2-256f' : 'slh-dsa-sha2-128f');
}
