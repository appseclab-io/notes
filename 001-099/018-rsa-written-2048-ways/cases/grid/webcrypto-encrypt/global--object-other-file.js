const { RSA_OAEP } = require('./settings.js');

// Encrypt with RSA through WebCrypto: RSA-OAEP. The global crypto, with no import. The object from another file of the project.
function run({ encryptionKey, secret }) {
  return crypto.subtle.encrypt(RSA_OAEP, encryptionKey, secret);
}

module.exports = { run };
