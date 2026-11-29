const { subtle } = require('node:crypto').webcrypto;
const { RSA_OAEP } = require('./settings.js');

// Encrypt with RSA through WebCrypto: RSA-OAEP. subtle taken from webcrypto of the module. The object from another file of the project.
function run({ encryptionKey, secret }) {
  return subtle.encrypt(RSA_OAEP, encryptionKey, secret);
}

module.exports = { run };
