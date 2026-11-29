const crypto = require('node:crypto');
const constants = require('node:constants');

// Encrypt with RSA: PKCS #1 v1.5 padding. The constant from require('node:constants').
function run({ publicKey, secret }) {
  return crypto.publicEncrypt({ key: publicKey, padding: constants.RSA_PKCS1_PADDING }, secret);
}

module.exports = { run };
