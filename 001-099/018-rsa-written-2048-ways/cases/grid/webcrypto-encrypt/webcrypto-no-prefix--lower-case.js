const { webcrypto } = require('crypto');

// Encrypt with RSA through WebCrypto: RSA-OAEP. webcrypto taken by name from require('crypto'). The name in lower case.
function run({ encryptionKey, secret }) {
  return webcrypto.subtle.encrypt({ name: 'rsa-oaep' }, encryptionKey, secret);
}

module.exports = { run };
