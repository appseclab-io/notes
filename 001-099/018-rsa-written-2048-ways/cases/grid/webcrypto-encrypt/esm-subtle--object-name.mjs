import { subtle } from 'node:crypto';

// Encrypt with RSA through WebCrypto: RSA-OAEP. ES module, subtle imported by name. The object under a name, inside the function.
export function run({ encryptionKey, secret }) {
  const algorithm = { name: 'RSA-OAEP' };
  return subtle.encrypt(algorithm, encryptionKey, secret);
}
