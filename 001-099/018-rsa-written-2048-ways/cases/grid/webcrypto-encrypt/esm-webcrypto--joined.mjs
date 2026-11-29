import { webcrypto } from 'node:crypto';

// Encrypt with RSA through WebCrypto: RSA-OAEP. ES module, webcrypto imported by name. The name as two strings joined with +.
export function run({ encryptionKey, secret }) {
  return webcrypto.subtle.encrypt({ name: 'RSA-' + 'OAEP' }, encryptionKey, secret);
}
