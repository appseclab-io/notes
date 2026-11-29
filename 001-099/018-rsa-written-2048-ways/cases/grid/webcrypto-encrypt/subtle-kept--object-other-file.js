const subtle = crypto.subtle;
const { RSA_OAEP } = require('./settings.js');

// Encrypt with RSA through WebCrypto: RSA-OAEP. subtle of the global kept in a constant. The object from another file of the project.
function run({ encryptionKey, secret }) {
  return subtle.encrypt(RSA_OAEP, encryptionKey, secret);
}

module.exports = { run };
