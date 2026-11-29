import { webcrypto } from 'node:crypto';
import { RSA_OAEP } from './settings.mjs';

// Encrypt with RSA through WebCrypto: RSA-OAEP. ES module, webcrypto imported by name. The object from another file of the project.
export function run({ encryptionKey, secret }) {
  return webcrypto.subtle.encrypt(RSA_OAEP, encryptionKey, secret);
}
