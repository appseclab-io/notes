const { webcrypto } = require('node:crypto');

// Encrypt with RSA through WebCrypto: RSA-OAEP. webcrypto taken by name from the module. The object in a parameter with a default value.
function run({ encryptionKey, secret }, algorithm = { name: 'RSA-OAEP' }) {
  return webcrypto.subtle.encrypt(algorithm, encryptionKey, secret);
}

module.exports = { run };
