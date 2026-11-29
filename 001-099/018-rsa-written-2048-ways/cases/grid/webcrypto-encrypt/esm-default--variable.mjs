import crypto from 'node:crypto';

// Encrypt with RSA through WebCrypto: RSA-OAEP. ES module, default import of the module. The name in a variable set on another line.
export function run({ encryptionKey, secret }) {
  let name;
  name = 'RSA-OAEP';
  return crypto.subtle.encrypt({ name: name }, encryptionKey, secret);
}
