import crypto from 'node:crypto';

// Sign with RSA through WebCrypto: RSA-PSS. ES module, default import of the module. The object frozen, in a constant of the file.
const RSA_PSS = Object.freeze({ name: 'RSA-PSS', saltLength: 32 });

export function run({ signingKey, data }) {
  return crypto.subtle.sign(RSA_PSS, signingKey, data);
}
