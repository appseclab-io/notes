import crypto from 'node:crypto';

// Encrypt with RSA through WebCrypto: RSA-OAEP. ES module, default import of the module. The object in a parameter with a default value.
export function run({ encryptionKey, secret }, algorithm = { name: 'RSA-OAEP' }) {
  return crypto.subtle.encrypt(algorithm, encryptionKey, secret);
}
