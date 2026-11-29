import crypto from 'node:crypto';

// Sign with RSA through WebCrypto: RSA-PSS. ES module, default import of the module. The name in a constant of the file.
const ALGORITHM_NAME = 'RSA-PSS';

export function run({ signingKey, data }) {
  return crypto.subtle.sign({ name: ALGORITHM_NAME, saltLength: 32 }, signingKey, data);
}
