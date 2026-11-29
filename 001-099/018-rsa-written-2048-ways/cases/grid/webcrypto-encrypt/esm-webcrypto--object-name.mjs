import { webcrypto } from 'node:crypto';

// Encrypt with RSA through WebCrypto: RSA-OAEP. ES module, webcrypto imported by name. The object under a name, inside the function.
export function run({ encryptionKey, secret }) {
  const algorithm = { name: 'RSA-OAEP' };
  return webcrypto.subtle.encrypt(algorithm, encryptionKey, secret);
}
