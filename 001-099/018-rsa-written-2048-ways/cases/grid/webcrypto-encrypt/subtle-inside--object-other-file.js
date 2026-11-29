const { RSA_OAEP } = require('./settings.js');

// Encrypt with RSA through WebCrypto: RSA-OAEP. subtle taken inside the function. The object from another file of the project.
function run({ encryptionKey, secret }) {
  const { subtle } = crypto;
  return subtle.encrypt(RSA_OAEP, encryptionKey, secret);
}

module.exports = { run };
