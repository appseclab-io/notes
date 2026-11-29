const { constants, publicEncrypt } = require('node:crypto');

// Encrypt with RSA: PKCS #1 v1.5 padding. constants taken by name from the module.
function run({ publicKey, secret }) {
  return publicEncrypt({ key: publicKey, padding: constants.RSA_PKCS1_PADDING }, secret);
}

module.exports = { run };
