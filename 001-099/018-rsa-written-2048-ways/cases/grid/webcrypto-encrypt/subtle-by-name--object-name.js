const { subtle } = require('node:crypto');

// Encrypt with RSA through WebCrypto: RSA-OAEP. subtle taken by name from the module. The object under a name, inside the function.
function run({ encryptionKey, secret }) {
  const algorithm = { name: 'RSA-OAEP' };
  return subtle.encrypt(algorithm, encryptionKey, secret);
}

module.exports = { run };
