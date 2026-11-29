const { webcrypto } = require('crypto');

// Encrypt with RSA through WebCrypto: RSA-OAEP. webcrypto taken by name from require('crypto'). The control: written in the call.
function run({ encryptionKey, secret }) {
  return webcrypto.subtle.encrypt({ name: 'RSA-OAEP' }, encryptionKey, secret);
}

module.exports = { run };
