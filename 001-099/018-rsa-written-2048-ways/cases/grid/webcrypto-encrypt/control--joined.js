const crypto = require('node:crypto');

// Encrypt with RSA through WebCrypto: RSA-OAEP. The control: crypto.subtle of require('node:crypto'). The name as two strings joined with +.
function run({ encryptionKey, secret }) {
  return crypto.subtle.encrypt({ name: 'RSA-' + 'OAEP' }, encryptionKey, secret);
}

module.exports = { run };
