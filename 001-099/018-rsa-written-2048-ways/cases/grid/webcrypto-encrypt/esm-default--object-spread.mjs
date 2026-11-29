import crypto from 'node:crypto';

// Encrypt with RSA through WebCrypto: RSA-OAEP. ES module, default import of the module. The object spread from a base.
const BASE = { name: 'RSA-OAEP' };

export function run({ encryptionKey, secret }) {
  return crypto.subtle.encrypt({ ...BASE }, encryptionKey, secret);
}
