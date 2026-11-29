const { RSA_OAEP } = require('./settings.js');

// Encrypt with RSA through WebCrypto: RSA-OAEP. globalThis.crypto. The object from another file of the project.
function run({ encryptionKey, secret }) {
  return globalThis.crypto.subtle.encrypt(RSA_OAEP, encryptionKey, secret);
}

module.exports = { run };
