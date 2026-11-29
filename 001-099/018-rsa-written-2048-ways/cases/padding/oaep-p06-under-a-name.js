const crypto = require('node:crypto');

// Encrypt with RSA: OAEP, the padding named in the call. The constant under a name.
function run({ publicKey, secret }) {
  const padding = crypto.constants.RSA_PKCS1_OAEP_PADDING;
  return crypto.publicEncrypt({ key: publicKey, padding }, secret);
}

module.exports = { run };
