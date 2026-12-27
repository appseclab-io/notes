import crypto from 'node:crypto';

// Make an SLH-DSA key pair. TypeScript, default import. The name as an item of a list of the file, by its index.
const SIGNATURES = ['slh-dsa-sha2-128s', 'slh-dsa-sha2-192s', 'slh-dsa-sha2-256s'];

export function run() {
  return crypto.generateKeyPairSync(SIGNATURES[2]);
}
