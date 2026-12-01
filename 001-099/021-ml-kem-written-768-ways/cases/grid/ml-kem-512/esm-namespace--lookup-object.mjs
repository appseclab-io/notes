import * as crypto from 'node:crypto';

// Make an ML-KEM key pair. ES module, namespace import. The name looked up in an object of the file, by its NIST category.
const KEM_BY_CATEGORY = { 1: 'ml-kem-512', 3: 'ml-kem-768', 5: 'ml-kem-1024' };

export function run() {
  return crypto.generateKeyPairSync(KEM_BY_CATEGORY[1]);
}
