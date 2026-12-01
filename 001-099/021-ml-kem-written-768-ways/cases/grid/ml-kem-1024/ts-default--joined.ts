import crypto from 'node:crypto';

// Make an ML-KEM key pair. TypeScript, default import. The name as two strings joined with +.
export function run() {
  return crypto.generateKeyPairSync('ml-kem-' + '1024');
}
