import { subtle } from 'node:crypto';

// Encrypt with RSA through WebCrypto: RSA-OAEP. ES module, subtle imported by name. The name in lower case.
export function run({ encryptionKey, secret }) {
  return subtle.encrypt({ name: 'rsa-oaep' }, encryptionKey, secret);
}
