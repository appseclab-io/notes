import { subtle } from 'node:crypto';

// Encrypt with RSA through WebCrypto: RSA-OAEP. ES module, subtle imported by name. The control: written in the call.
export function run({ encryptionKey, secret }) {
  return subtle.encrypt({ name: 'RSA-OAEP' }, encryptionKey, secret);
}
