const crypto = require('node:crypto');

const { RSA_PKCS1_PADDING } = crypto.constants;

// Encrypt with RSA: PKCS #1 v1.5 padding. The constant taken by name.
function run({ publicKey, secret }) {
  return crypto.publicEncrypt({ key: publicKey, padding: RSA_PKCS1_PADDING }, secret);
}

module.exports = { run };
