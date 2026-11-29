const { webcrypto } = require('crypto');

// Encrypt with RSA through WebCrypto: RSA-OAEP. webcrypto taken by name from require('crypto'). The object spread from a base.
const BASE = { name: 'RSA-OAEP' };

function run({ encryptionKey, secret }) {
  return webcrypto.subtle.encrypt({ ...BASE }, encryptionKey, secret);
}

module.exports = { run };
