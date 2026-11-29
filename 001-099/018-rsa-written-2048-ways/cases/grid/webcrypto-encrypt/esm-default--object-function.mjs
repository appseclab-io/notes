import crypto from 'node:crypto';

// Encrypt with RSA through WebCrypto: RSA-OAEP. ES module, default import of the module. The object returned by a function.
function sealingAlgorithm() {
  return { name: 'RSA-OAEP' };
}

export function run({ encryptionKey, secret }) {
  return crypto.subtle.encrypt(sealingAlgorithm(), encryptionKey, secret);
}
