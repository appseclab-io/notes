const crypto = require('node:crypto');

// Encrypt with RSA: PKCS #1 v1.5 padding. The control: crypto.constants.NAME.
function run({ publicKey, secret }) {
  return crypto.publicEncrypt({ key: publicKey, padding: crypto.constants.RSA_PKCS1_PADDING }, secret);
}

module.exports = { run };
