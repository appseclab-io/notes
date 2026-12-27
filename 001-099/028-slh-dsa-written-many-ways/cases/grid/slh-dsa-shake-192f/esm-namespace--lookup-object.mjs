import * as crypto from 'node:crypto';

// Make an SLH-DSA key pair. ES module, namespace import. The name looked up in an object of the file, by its NIST category.
const SIGNATURE_BY_CATEGORY = { 1: 'slh-dsa-shake-128f', 3: 'slh-dsa-shake-192f', 5: 'slh-dsa-shake-256f' };

export function run() {
  return crypto.generateKeyPairSync(SIGNATURE_BY_CATEGORY[3]);
}
