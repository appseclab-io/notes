const crypto = require('node:crypto');

// Encrypt with RSA through WebCrypto: RSA-OAEP. The control: crypto.subtle of require('node:crypto'). The object returned by a function.
function sealingAlgorithm() {
  return { name: 'RSA-OAEP' };
}

function run({ encryptionKey, secret }) {
  return crypto.subtle.encrypt(sealingAlgorithm(), encryptionKey, secret);
}

module.exports = { run };
