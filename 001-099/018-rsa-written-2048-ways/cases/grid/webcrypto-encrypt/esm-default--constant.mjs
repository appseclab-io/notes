import crypto from 'node:crypto';

// Encrypt with RSA through WebCrypto: RSA-OAEP. ES module, default import of the module. The name in a constant of the file.
const ALGORITHM_NAME = 'RSA-OAEP';

export function run({ encryptionKey, secret }) {
  return crypto.subtle.encrypt({ name: ALGORITHM_NAME }, encryptionKey, secret);
}
