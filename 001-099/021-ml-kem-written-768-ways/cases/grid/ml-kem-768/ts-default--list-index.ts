import crypto from 'node:crypto';

// Make an ML-KEM key pair. TypeScript, default import. The name as an item of a list of the file, by its index.
const KEMS = ['ml-kem-512', 'ml-kem-768', 'ml-kem-1024'];

export function run() {
  return crypto.generateKeyPairSync(KEMS[1]);
}
