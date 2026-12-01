import { generateKeyPairSync } from 'node:crypto';

// Make an ML-KEM key pair. ES module, the function imported by name. One of two names, by a flag the run leaves unset.
export function run(_input, fallback) {
  return generateKeyPairSync(fallback ? 'ml-kem-512' : 'ml-kem-768');
}
