import { subtle } from 'node:crypto';

// Encrypt with RSA through WebCrypto: RSA-OAEP. ES module, subtle imported by name. The name as two strings joined with +.
export function run({ encryptionKey, secret }) {
  return subtle.encrypt({ name: 'RSA-' + 'OAEP' }, encryptionKey, secret);
}
