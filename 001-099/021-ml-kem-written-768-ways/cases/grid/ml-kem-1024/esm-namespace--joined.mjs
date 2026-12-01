import * as crypto from 'node:crypto';

// Make an ML-KEM key pair. ES module, namespace import. The name as two strings joined with +.
export function run() {
  return crypto.generateKeyPairSync('ml-kem-' + '1024');
}
