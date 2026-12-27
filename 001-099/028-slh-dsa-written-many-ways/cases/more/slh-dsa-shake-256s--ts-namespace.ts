import * as crypto from 'node:crypto';

// Make an SLH-DSA key pair. TypeScript, namespace import. The control: the name written in the call.
export function run() {
  return crypto.generateKeyPairSync('slh-dsa-shake-256s');
}
