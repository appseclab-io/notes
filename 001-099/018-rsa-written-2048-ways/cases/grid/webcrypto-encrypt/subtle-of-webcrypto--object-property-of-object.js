const { subtle } = require('node:crypto').webcrypto;

// Encrypt with RSA through WebCrypto: RSA-OAEP. subtle taken from webcrypto of the module. The object in a property of an object of the file.
const settings = { sealing: { name: 'RSA-OAEP' } };

function run({ encryptionKey, secret }) {
  return subtle.encrypt(settings.sealing, encryptionKey, secret);
}

module.exports = { run };
