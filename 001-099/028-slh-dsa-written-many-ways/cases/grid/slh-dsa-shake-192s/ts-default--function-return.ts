import crypto from 'node:crypto';

// Make an SLH-DSA key pair. TypeScript, default import. The name returned by a function of the file.
function signatureName() {
  return 'slh-dsa-shake-192s';
}

export function run() {
  return crypto.generateKeyPairSync(signatureName());
}
