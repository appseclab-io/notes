import { webcrypto } from 'node:crypto';

// Encrypt with RSA through WebCrypto: RSA-OAEP. ES module, webcrypto imported by name. The name in lower case.
export function run({ encryptionKey, secret }) {
  return webcrypto.subtle.encrypt({ name: 'rsa-oaep' }, encryptionKey, secret);
}
