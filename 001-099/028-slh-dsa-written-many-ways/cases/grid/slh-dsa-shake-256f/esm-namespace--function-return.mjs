import * as crypto from 'node:crypto';

// Make an SLH-DSA key pair. ES module, namespace import. The name returned by a function of the file.
function signatureName() {
  return 'slh-dsa-shake-256f';
}

export function run() {
  return crypto.generateKeyPairSync(signatureName());
}
