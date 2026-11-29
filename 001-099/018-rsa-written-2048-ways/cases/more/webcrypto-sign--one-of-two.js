const crypto = require('node:crypto');

// Sign with RSA through WebCrypto: RSA-PSS. The control: crypto.subtle of require('node:crypto'). One of two names, both RSA.
function run({ signingKey, data }, legacy) {
  return crypto.subtle.sign({ name: legacy ? 'RSASSA-PKCS1-v1_5' : 'RSA-PSS', saltLength: 32 }, signingKey, data);
}

module.exports = { run };
