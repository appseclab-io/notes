import { subtle } from 'node:crypto';

// Encrypt with RSA through WebCrypto: RSA-OAEP. ES module, subtle imported by name. The object in a parameter with a default value.
export function run({ encryptionKey, secret }, algorithm = { name: 'RSA-OAEP' }) {
  return subtle.encrypt(algorithm, encryptionKey, secret);
}
