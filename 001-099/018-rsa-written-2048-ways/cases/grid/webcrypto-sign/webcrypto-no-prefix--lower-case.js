const { webcrypto } = require('crypto');

// Sign with RSA through WebCrypto: RSA-PSS. webcrypto taken by name from require('crypto'). The name in lower case.
function run({ signingKey, data }) {
  return webcrypto.subtle.sign({ name: 'rsa-pss', saltLength: 32 }, signingKey, data);
}

module.exports = { run };
