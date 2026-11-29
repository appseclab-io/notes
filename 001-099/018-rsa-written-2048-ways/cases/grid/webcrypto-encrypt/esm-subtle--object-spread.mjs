import { subtle } from 'node:crypto';

// Encrypt with RSA through WebCrypto: RSA-OAEP. ES module, subtle imported by name. The object spread from a base.
const BASE = { name: 'RSA-OAEP' };

export function run({ encryptionKey, secret }) {
  return subtle.encrypt({ ...BASE }, encryptionKey, secret);
}
