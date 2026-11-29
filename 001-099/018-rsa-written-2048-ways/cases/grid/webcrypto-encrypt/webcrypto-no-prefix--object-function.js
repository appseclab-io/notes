const { webcrypto } = require('crypto');

// Encrypt with RSA through WebCrypto: RSA-OAEP. webcrypto taken by name from require('crypto'). The object returned by a function.
function sealingAlgorithm() {
  return { name: 'RSA-OAEP' };
}

function run({ encryptionKey, secret }) {
  return webcrypto.subtle.encrypt(sealingAlgorithm(), encryptionKey, secret);
}

module.exports = { run };
