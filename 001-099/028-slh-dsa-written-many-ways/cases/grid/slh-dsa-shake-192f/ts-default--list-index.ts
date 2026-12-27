import crypto from 'node:crypto';

// Make an SLH-DSA key pair. TypeScript, default import. The name as an item of a list of the file, by its index.
const SIGNATURES = ['slh-dsa-shake-128f', 'slh-dsa-shake-192f', 'slh-dsa-shake-256f'];

export function run() {
  return crypto.generateKeyPairSync(SIGNATURES[1]);
}
