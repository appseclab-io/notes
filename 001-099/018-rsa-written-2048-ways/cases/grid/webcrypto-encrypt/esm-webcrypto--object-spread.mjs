import { webcrypto } from 'node:crypto';

// Encrypt with RSA through WebCrypto: RSA-OAEP. ES module, webcrypto imported by name. The object spread from a base.
const BASE = { name: 'RSA-OAEP' };

export function run({ encryptionKey, secret }) {
  return webcrypto.subtle.encrypt({ ...BASE }, encryptionKey, secret);
}
