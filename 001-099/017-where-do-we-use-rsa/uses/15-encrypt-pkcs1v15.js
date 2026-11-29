const crypto = require('node:crypto');

// 15. Encrypting with the older PKCS #1 v1.5 padding
function sealLegacy(publicKey, secret) {
  return crypto.publicEncrypt({ key: publicKey, padding: crypto.constants.RSA_PKCS1_PADDING }, secret);
}

module.exports = { sealLegacy };
