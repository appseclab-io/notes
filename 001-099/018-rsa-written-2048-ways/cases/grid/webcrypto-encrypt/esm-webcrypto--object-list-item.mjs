import { webcrypto } from 'node:crypto';

// Encrypt with RSA through WebCrypto: RSA-OAEP. ES module, webcrypto imported by name. The object as the first item of a list.
const CHOICES = [{ name: 'RSA-OAEP' }];

export function run({ encryptionKey, secret }) {
  return webcrypto.subtle.encrypt(CHOICES[0], encryptionKey, secret);
}
