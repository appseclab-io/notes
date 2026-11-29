import crypto from 'node:crypto';

// Encrypt with RSA through WebCrypto: RSA-OAEP. ES module, default import of the module. The object frozen, in a constant of the file.
const RSA_OAEP = Object.freeze({ name: 'RSA-OAEP' });

export function run({ encryptionKey, secret }) {
  return crypto.subtle.encrypt(RSA_OAEP, encryptionKey, secret);
}
