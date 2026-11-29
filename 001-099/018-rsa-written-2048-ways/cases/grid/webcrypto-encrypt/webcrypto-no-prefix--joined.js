const { webcrypto } = require('crypto');

// Encrypt with RSA through WebCrypto: RSA-OAEP. webcrypto taken by name from require('crypto'). The name as two strings joined with +.
function run({ encryptionKey, secret }) {
  return webcrypto.subtle.encrypt({ name: 'RSA-' + 'OAEP' }, encryptionKey, secret);
}

module.exports = { run };
