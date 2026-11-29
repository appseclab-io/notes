const crypto = require('node:crypto');

// 12. A secret encrypted to a public key: OAEP padding with SHA-256
function sealForPartner(publicKey, secret) {
  return crypto.publicEncrypt(
    { key: publicKey, padding: crypto.constants.RSA_PKCS1_OAEP_PADDING, oaepHash: 'sha256' },
    secret,
  );
}

module.exports = { sealForPartner };
