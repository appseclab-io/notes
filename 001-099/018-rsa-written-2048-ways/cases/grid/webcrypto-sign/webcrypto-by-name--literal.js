const { webcrypto } = require('node:crypto');

// Sign with RSA through WebCrypto: RSA-PSS. webcrypto taken by name from the module. The control: written in the call.
function run({ signingKey, data }) {
  return webcrypto.subtle.sign({ name: 'RSA-PSS', saltLength: 32 }, signingKey, data);
}

module.exports = { run };
