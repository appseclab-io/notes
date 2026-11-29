const { subtle } = require('node:crypto');

// Encrypt with RSA through WebCrypto: RSA-OAEP. subtle taken by name from the module. The control: written in the call.
function run({ encryptionKey, secret }) {
  return subtle.encrypt({ name: 'RSA-OAEP' }, encryptionKey, secret);
}

module.exports = { run };
