const crypto = require('node:crypto');

// Encrypt with RSA: OAEP, the padding named in the call. The number.
function run({ publicKey, secret }) {
  return crypto.publicEncrypt({ key: publicKey, padding: 4 }, secret);
}

module.exports = { run };
