const { webcrypto } = require('crypto');
const { RSA_OAEP } = require('./settings.js');

// Encrypt with RSA through WebCrypto: RSA-OAEP. webcrypto taken by name from require('crypto'). The object from another file of the project.
function run({ encryptionKey, secret }) {
  return webcrypto.subtle.encrypt(RSA_OAEP, encryptionKey, secret);
}

module.exports = { run };
