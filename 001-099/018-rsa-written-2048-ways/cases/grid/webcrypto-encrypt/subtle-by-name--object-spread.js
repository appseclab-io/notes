const { subtle } = require('node:crypto');

// Encrypt with RSA through WebCrypto: RSA-OAEP. subtle taken by name from the module. The object spread from a base.
const BASE = { name: 'RSA-OAEP' };

function run({ encryptionKey, secret }) {
  return subtle.encrypt({ ...BASE }, encryptionKey, secret);
}

module.exports = { run };
