const crypto = require('node:crypto');

const { RSA_PKCS1_OAEP_PADDING } = crypto.constants;

// Encrypt with RSA: OAEP, the padding named in the call. The constant taken by name.
function run({ publicKey, secret }) {
  return crypto.publicEncrypt({ key: publicKey, padding: RSA_PKCS1_OAEP_PADDING }, secret);
}

module.exports = { run };
