const crypto = require('node:crypto');

// Encrypt with RSA: PKCS #1 v1.5 padding. The number.
function run({ publicKey, secret }) {
  return crypto.publicEncrypt({ key: publicKey, padding: 1 }, secret);
}

module.exports = { run };
