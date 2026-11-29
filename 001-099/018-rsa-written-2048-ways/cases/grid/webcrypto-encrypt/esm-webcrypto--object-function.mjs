import { webcrypto } from 'node:crypto';

// Encrypt with RSA through WebCrypto: RSA-OAEP. ES module, webcrypto imported by name. The object returned by a function.
function sealingAlgorithm() {
  return { name: 'RSA-OAEP' };
}

export function run({ encryptionKey, secret }) {
  return webcrypto.subtle.encrypt(sealingAlgorithm(), encryptionKey, secret);
}
