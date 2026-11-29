import { webcrypto } from 'node:crypto';

// Sign with RSA through WebCrypto: RSA-PSS. ES module, webcrypto imported by name. The object returned by a function.
function signingAlgorithm() {
  return { name: 'RSA-PSS', saltLength: 32 };
}

export function run({ signingKey, data }) {
  return webcrypto.subtle.sign(signingAlgorithm(), signingKey, data);
}
