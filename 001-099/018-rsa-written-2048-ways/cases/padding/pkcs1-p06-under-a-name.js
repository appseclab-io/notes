const crypto = require('node:crypto');

// Encrypt with RSA: PKCS #1 v1.5 padding. The constant under a name.
function run({ publicKey, secret }) {
  const padding = crypto.constants.RSA_PKCS1_PADDING;
  return crypto.publicEncrypt({ key: publicKey, padding }, secret);
}

module.exports = { run };
