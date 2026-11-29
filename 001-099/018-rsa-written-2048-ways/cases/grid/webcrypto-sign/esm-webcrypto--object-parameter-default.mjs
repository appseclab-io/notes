import { webcrypto } from 'node:crypto';

// Sign with RSA through WebCrypto: RSA-PSS. ES module, webcrypto imported by name. The object in a parameter with a default value.
export function run({ signingKey, data }, algorithm = { name: 'RSA-PSS', saltLength: 32 }) {
  return webcrypto.subtle.sign(algorithm, signingKey, data);
}
