import * as crypto from 'node:crypto';

// Make an SLH-DSA key pair. ES module, namespace import. The name looked up in an object of the file, by its NIST category.
const SIGNATURE_BY_CATEGORY = { 1: 'slh-dsa-sha2-128f', 3: 'slh-dsa-sha2-192f', 5: 'slh-dsa-sha2-256f' };

export function run() {
  return crypto.generateKeyPairSync(SIGNATURE_BY_CATEGORY[3]);
}
