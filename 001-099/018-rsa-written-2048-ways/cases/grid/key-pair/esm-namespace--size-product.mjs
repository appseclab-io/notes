import * as crypto from 'node:crypto';

// Make an RSA key pair of 3,072 bits. ES module, namespace import. The size as a product.
export function run() {
  return crypto.generateKeyPairSync('rsa', { modulusLength: 3 * 1024 });
}
