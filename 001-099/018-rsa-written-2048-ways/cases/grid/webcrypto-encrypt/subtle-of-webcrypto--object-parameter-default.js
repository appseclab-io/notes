const { subtle } = require('node:crypto').webcrypto;

// Encrypt with RSA through WebCrypto: RSA-OAEP. subtle taken from webcrypto of the module. The object in a parameter with a default value.
function run({ encryptionKey, secret }, algorithm = { name: 'RSA-OAEP' }) {
  return subtle.encrypt(algorithm, encryptionKey, secret);
}

module.exports = { run };
