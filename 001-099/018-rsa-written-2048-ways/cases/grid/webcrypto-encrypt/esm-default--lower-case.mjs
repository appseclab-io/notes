import crypto from 'node:crypto';

// Encrypt with RSA through WebCrypto: RSA-OAEP. ES module, default import of the module. The name in lower case.
export function run({ encryptionKey, secret }) {
  return crypto.subtle.encrypt({ name: 'rsa-oaep' }, encryptionKey, secret);
}
