import crypto from 'node:crypto';

// Make an SLH-DSA key pair. TypeScript, default import. The name in a constant of the file.
const SIGNATURE = 'slh-dsa-shake-128f';

export function run() {
  return crypto.generateKeyPairSync(SIGNATURE);
}
