import crypto from 'node:crypto';

// Make an SLH-DSA key pair. TypeScript, default import. The name as the standard writes it, turned to lower case in the call.
export function run() {
  return crypto.generateKeyPairSync('SLH-DSA-SHAKE-192f'.toLowerCase());
}
