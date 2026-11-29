const { webcrypto } = require('node:crypto');

// Sign with RSA through WebCrypto: RSA-PSS. webcrypto taken by name from the module. The name as two strings joined with +.
function run({ signingKey, data }) {
  return webcrypto.subtle.sign({ name: 'RSA-' + 'PSS', saltLength: 32 }, signingKey, data);
}

module.exports = { run };
