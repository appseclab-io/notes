import { generateKeyPairSync } from 'node:crypto';

// Make an SLH-DSA key pair. ES module, the function imported by name. One of two names, by a flag the run leaves unset.
export function run(_input, fallback) {
  return generateKeyPairSync(fallback ? 'slh-dsa-sha2-256f' : 'slh-dsa-sha2-128f');
}
