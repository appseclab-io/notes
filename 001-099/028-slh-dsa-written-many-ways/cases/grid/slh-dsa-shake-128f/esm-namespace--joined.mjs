import * as crypto from 'node:crypto';

// Make an SLH-DSA key pair. ES module, namespace import. The name as two strings joined with +.
export function run() {
  return crypto.generateKeyPairSync('slh-dsa-shake-' + '128f');
}
