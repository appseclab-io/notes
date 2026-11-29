import { webcrypto } from 'node:crypto';

// Encrypt with RSA through WebCrypto: RSA-OAEP. ES module, webcrypto imported by name. The control: written in the call.
export function run({ encryptionKey, secret }) {
  return webcrypto.subtle.encrypt({ name: 'RSA-OAEP' }, encryptionKey, secret);
}
