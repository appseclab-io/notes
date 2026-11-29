const crypto = require('node:crypto');

// Encrypt with RSA through WebCrypto: RSA-OAEP. The control: crypto.subtle of require('node:crypto'). The name in lower case.
function run({ encryptionKey, secret }) {
  return crypto.subtle.encrypt({ name: 'rsa-oaep' }, encryptionKey, secret);
}

module.exports = { run };
