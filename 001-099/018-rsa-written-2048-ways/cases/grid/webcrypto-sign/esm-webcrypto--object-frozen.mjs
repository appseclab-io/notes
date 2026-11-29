import { webcrypto } from 'node:crypto';

// Sign with RSA through WebCrypto: RSA-PSS. ES module, webcrypto imported by name. The object frozen, in a constant of the file.
const RSA_PSS = Object.freeze({ name: 'RSA-PSS', saltLength: 32 });

export function run({ signingKey, data }) {
  return webcrypto.subtle.sign(RSA_PSS, signingKey, data);
}
