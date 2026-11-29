import { subtle } from 'node:crypto';

// Encrypt with RSA through WebCrypto: RSA-OAEP. ES module, subtle imported by name. The name in a variable set on another line.
export function run({ encryptionKey, secret }) {
  let name;
  name = 'RSA-OAEP';
  return subtle.encrypt({ name: name }, encryptionKey, secret);
}
