import crypto from 'node:crypto';

// Make an SLH-DSA key pair. TypeScript, default import. The control: the name written in the call.
export function run() {
  return crypto.generateKeyPairSync('slh-dsa-shake-192s');
}
