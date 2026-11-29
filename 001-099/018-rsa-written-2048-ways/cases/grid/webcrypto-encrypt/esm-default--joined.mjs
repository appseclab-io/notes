import crypto from 'node:crypto';

// Encrypt with RSA through WebCrypto: RSA-OAEP. ES module, default import of the module. The name as two strings joined with +.
export function run({ encryptionKey, secret }) {
  return crypto.subtle.encrypt({ name: 'RSA-' + 'OAEP' }, encryptionKey, secret);
}
