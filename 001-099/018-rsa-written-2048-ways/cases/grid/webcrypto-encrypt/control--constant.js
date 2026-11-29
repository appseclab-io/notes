const crypto = require('node:crypto');

// Encrypt with RSA through WebCrypto: RSA-OAEP. The control: crypto.subtle of require('node:crypto'). The name in a constant of the file.
const ALGORITHM_NAME = 'RSA-OAEP';

function run({ encryptionKey, secret }) {
  return crypto.subtle.encrypt({ name: ALGORITHM_NAME }, encryptionKey, secret);
}

module.exports = { run };
