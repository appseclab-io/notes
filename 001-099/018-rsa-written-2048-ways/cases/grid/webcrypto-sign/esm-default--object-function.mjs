import crypto from 'node:crypto';

// Sign with RSA through WebCrypto: RSA-PSS. ES module, default import of the module. The object returned by a function.
function signingAlgorithm() {
  return { name: 'RSA-PSS', saltLength: 32 };
}

export function run({ signingKey, data }) {
  return crypto.subtle.sign(signingAlgorithm(), signingKey, data);
}
