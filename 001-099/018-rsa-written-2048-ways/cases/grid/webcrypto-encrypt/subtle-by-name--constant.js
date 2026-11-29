const { subtle } = require('node:crypto');

// Encrypt with RSA through WebCrypto: RSA-OAEP. subtle taken by name from the module. The name in a constant of the file.
const ALGORITHM_NAME = 'RSA-OAEP';

function run({ encryptionKey, secret }) {
  return subtle.encrypt({ name: ALGORITHM_NAME }, encryptionKey, secret);
}

module.exports = { run };
