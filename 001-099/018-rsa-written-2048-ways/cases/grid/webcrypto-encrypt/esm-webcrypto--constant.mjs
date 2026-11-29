import { webcrypto } from 'node:crypto';

// Encrypt with RSA through WebCrypto: RSA-OAEP. ES module, webcrypto imported by name. The name in a constant of the file.
const ALGORITHM_NAME = 'RSA-OAEP';

export function run({ encryptionKey, secret }) {
  return webcrypto.subtle.encrypt({ name: ALGORITHM_NAME }, encryptionKey, secret);
}
