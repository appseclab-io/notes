const crypto = require('node:crypto');

// Encrypt with RSA through WebCrypto: RSA-OAEP. The control: crypto.subtle of require('node:crypto'). The algorithm as a string.
function run({ encryptionKey, secret }) {
  return crypto.subtle.encrypt('RSA-OAEP', encryptionKey, secret);
}

module.exports = { run };
