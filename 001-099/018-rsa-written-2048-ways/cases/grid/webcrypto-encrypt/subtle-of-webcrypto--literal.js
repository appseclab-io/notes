const { subtle } = require('node:crypto').webcrypto;

// Encrypt with RSA through WebCrypto: RSA-OAEP. subtle taken from webcrypto of the module. The control: written in the call.
function run({ encryptionKey, secret }) {
  return subtle.encrypt({ name: 'RSA-OAEP' }, encryptionKey, secret);
}

module.exports = { run };
