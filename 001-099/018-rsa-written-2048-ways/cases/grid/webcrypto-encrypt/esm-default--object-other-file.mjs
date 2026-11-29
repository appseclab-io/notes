import crypto from 'node:crypto';
import { RSA_OAEP } from './settings.mjs';

// Encrypt with RSA through WebCrypto: RSA-OAEP. ES module, default import of the module. The object from another file of the project.
export function run({ encryptionKey, secret }) {
  return crypto.subtle.encrypt(RSA_OAEP, encryptionKey, secret);
}
