import { webcrypto } from 'node:crypto';

// Encrypt with RSA through WebCrypto: RSA-OAEP. ES module, webcrypto imported by name. The object in a parameter with a default value.
export function run({ encryptionKey, secret }, algorithm = { name: 'RSA-OAEP' }) {
  return webcrypto.subtle.encrypt(algorithm, encryptionKey, secret);
}
