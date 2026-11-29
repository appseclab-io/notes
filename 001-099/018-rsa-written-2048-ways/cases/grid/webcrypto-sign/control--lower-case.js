const crypto = require('node:crypto');

// Sign with RSA through WebCrypto: RSA-PSS. The control: crypto.subtle of require('node:crypto'). The name in lower case.
function run({ signingKey, data }) {
  return crypto.subtle.sign({ name: 'rsa-pss', saltLength: 32 }, signingKey, data);
}

module.exports = { run };
