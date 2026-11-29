import { webcrypto } from 'node:crypto';

// Encrypt with RSA through WebCrypto: RSA-OAEP. ES module, webcrypto imported by name. The name in a variable set on another line.
export function run({ encryptionKey, secret }) {
  let name;
  name = 'RSA-OAEP';
  return webcrypto.subtle.encrypt({ name: name }, encryptionKey, secret);
}
