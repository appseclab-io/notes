const crypto = require('node:crypto');

// 14. Encrypting with the defaults: the call names no padding and no digest
function sealQuick(publicKey, secret) {
  return crypto.publicEncrypt(publicKey, secret);
}

module.exports = { sealQuick };
