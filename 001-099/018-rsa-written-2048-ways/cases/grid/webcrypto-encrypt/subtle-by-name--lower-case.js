const { subtle } = require('node:crypto');

// Encrypt with RSA through WebCrypto: RSA-OAEP. subtle taken by name from the module. The name in lower case.
function run({ encryptionKey, secret }) {
  return subtle.encrypt({ name: 'rsa-oaep' }, encryptionKey, secret);
}

module.exports = { run };
