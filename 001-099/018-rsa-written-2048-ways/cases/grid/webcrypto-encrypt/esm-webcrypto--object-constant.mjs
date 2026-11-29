import { webcrypto } from 'node:crypto';

// Encrypt with RSA through WebCrypto: RSA-OAEP. ES module, webcrypto imported by name. The object in a constant of the file.
const RSA_OAEP = { name: 'RSA-OAEP' };

export function run({ encryptionKey, secret }) {
  return webcrypto.subtle.encrypt(RSA_OAEP, encryptionKey, secret);
}
