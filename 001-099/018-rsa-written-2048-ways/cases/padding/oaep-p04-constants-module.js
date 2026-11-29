const crypto = require('node:crypto');
const constants = require('node:constants');

// Encrypt with RSA: OAEP, the padding named in the call. The constant from require('node:constants').
function run({ publicKey, secret }) {
  return crypto.publicEncrypt({ key: publicKey, padding: constants.RSA_PKCS1_OAEP_PADDING }, secret);
}

module.exports = { run };
