import crypto from 'node:crypto';

// Encrypt with RSA through WebCrypto: RSA-OAEP. ES module, default import of the module. The name from an environment variable, with a default.
export function run({ encryptionKey, secret }) {
  return crypto.subtle.encrypt({ name: process.env.SEAL_ALGORITHM || 'RSA-OAEP' }, encryptionKey, secret);
}
