import crypto from 'node:crypto';

// Sign with RSA through WebCrypto: RSA-PSS. ES module, default import of the module. The object in a parameter with a default value.
export function run({ signingKey, data }, algorithm = { name: 'RSA-PSS', saltLength: 32 }) {
  return crypto.subtle.sign(algorithm, signingKey, data);
}
