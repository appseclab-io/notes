const { webcrypto } = require('node:crypto');

// Encrypt with RSA through WebCrypto: RSA-OAEP. webcrypto taken by name from the module. The control: written in the call.
function run({ encryptionKey, secret }) {
  return webcrypto.subtle.encrypt({ name: 'RSA-OAEP' }, encryptionKey, secret);
}

module.exports = { run };
