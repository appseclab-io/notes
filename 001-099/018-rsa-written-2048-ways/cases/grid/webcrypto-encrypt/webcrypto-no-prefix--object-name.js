const { webcrypto } = require('crypto');

// Encrypt with RSA through WebCrypto: RSA-OAEP. webcrypto taken by name from require('crypto'). The object under a name, inside the function.
function run({ encryptionKey, secret }) {
  const algorithm = { name: 'RSA-OAEP' };
  return webcrypto.subtle.encrypt(algorithm, encryptionKey, secret);
}

module.exports = { run };
