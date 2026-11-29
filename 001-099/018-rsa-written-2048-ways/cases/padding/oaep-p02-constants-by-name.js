const { constants, publicEncrypt } = require('node:crypto');

// Encrypt with RSA: OAEP, the padding named in the call. constants taken by name from the module.
function run({ publicKey, secret }) {
  return publicEncrypt({ key: publicKey, padding: constants.RSA_PKCS1_OAEP_PADDING }, secret);
}

module.exports = { run };
