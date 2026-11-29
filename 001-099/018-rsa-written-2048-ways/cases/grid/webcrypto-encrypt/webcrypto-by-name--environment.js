const { webcrypto } = require('node:crypto');

// Encrypt with RSA through WebCrypto: RSA-OAEP. webcrypto taken by name from the module. The name from an environment variable, with a default.
function run({ encryptionKey, secret }) {
  return webcrypto.subtle.encrypt({ name: process.env.SEAL_ALGORITHM || 'RSA-OAEP' }, encryptionKey, secret);
}

module.exports = { run };
