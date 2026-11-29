const { webcrypto } = require('crypto');

// Encrypt with RSA through WebCrypto: RSA-OAEP. webcrypto taken by name from require('crypto'). The object frozen, in a constant of the file.
const RSA_OAEP = Object.freeze({ name: 'RSA-OAEP' });

function run({ encryptionKey, secret }) {
  return webcrypto.subtle.encrypt(RSA_OAEP, encryptionKey, secret);
}

module.exports = { run };
