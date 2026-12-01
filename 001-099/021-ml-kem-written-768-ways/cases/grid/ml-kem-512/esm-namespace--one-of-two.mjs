import * as crypto from 'node:crypto';

// Make an ML-KEM key pair. ES module, namespace import. One of two names, by a flag the run leaves unset.
export function run(_input, fallback) {
  return crypto.generateKeyPairSync(fallback ? 'ml-kem-1024' : 'ml-kem-512');
}
