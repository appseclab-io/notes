import { generateKeyPairSync } from 'node:crypto';

// Make an RSA key pair of 3,072 bits. ES module, the function imported by name. The size as a product.
export function run() {
  return generateKeyPairSync('rsa', { modulusLength: 3 * 1024 });
}
