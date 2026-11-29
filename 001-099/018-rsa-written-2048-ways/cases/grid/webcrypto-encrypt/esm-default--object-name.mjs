import crypto from 'node:crypto';

// Encrypt with RSA through WebCrypto: RSA-OAEP. ES module, default import of the module. The object under a name, inside the function.
export function run({ encryptionKey, secret }) {
  const algorithm = { name: 'RSA-OAEP' };
  return crypto.subtle.encrypt(algorithm, encryptionKey, secret);
}
