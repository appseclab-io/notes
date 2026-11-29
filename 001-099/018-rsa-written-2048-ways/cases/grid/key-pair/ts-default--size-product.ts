import crypto from 'node:crypto';

// Make an RSA key pair of 3,072 bits. TypeScript, default import, with types. The size as a product.
export function run() {
  return crypto.generateKeyPairSync('rsa', { modulusLength: 3 * 1024 });
}
