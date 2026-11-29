const crypto = require('node:crypto');

// Encrypt with RSA through WebCrypto: RSA-OAEP. The control: crypto.subtle of require('node:crypto'). The name from an environment variable, with a default.
function run({ encryptionKey, secret }) {
  return crypto.subtle.encrypt({ name: process.env.SEAL_ALGORITHM || 'RSA-OAEP' }, encryptionKey, secret);
}

module.exports = { run };
