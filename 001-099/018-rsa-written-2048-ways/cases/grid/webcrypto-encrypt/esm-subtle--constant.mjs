import { subtle } from 'node:crypto';

// Encrypt with RSA through WebCrypto: RSA-OAEP. ES module, subtle imported by name. The name in a constant of the file.
const ALGORITHM_NAME = 'RSA-OAEP';

export function run({ encryptionKey, secret }) {
  return subtle.encrypt({ name: ALGORITHM_NAME }, encryptionKey, secret);
}
