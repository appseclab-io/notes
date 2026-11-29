const { subtle } = require('node:crypto').webcrypto;

// Encrypt with RSA through WebCrypto: RSA-OAEP. subtle taken from webcrypto of the module. The object frozen, in a constant of the file.
const RSA_OAEP = Object.freeze({ name: 'RSA-OAEP' });

function run({ encryptionKey, secret }) {
  return subtle.encrypt(RSA_OAEP, encryptionKey, secret);
}

module.exports = { run };
