const crypto = require('node:crypto');

// Encrypt with RSA: OAEP, the padding named in the call. The control: crypto.constants.NAME.
function run({ publicKey, secret }) {
  return crypto.publicEncrypt({ key: publicKey, padding: crypto.constants.RSA_PKCS1_OAEP_PADDING }, secret);
}

module.exports = { run };
