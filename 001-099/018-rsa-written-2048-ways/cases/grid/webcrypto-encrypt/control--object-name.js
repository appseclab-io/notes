const crypto = require('node:crypto');

// Encrypt with RSA through WebCrypto: RSA-OAEP. The control: crypto.subtle of require('node:crypto'). The object under a name, inside the function.
function run({ encryptionKey, secret }) {
  const algorithm = { name: 'RSA-OAEP' };
  return crypto.subtle.encrypt(algorithm, encryptionKey, secret);
}

module.exports = { run };
