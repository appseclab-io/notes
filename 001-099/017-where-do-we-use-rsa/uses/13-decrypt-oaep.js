const crypto = require('node:crypto');

// 13. Opening what a partner encrypted to our key
function openFromPartner(privateKey, sealed) {
  return crypto.privateDecrypt(
    { key: privateKey, padding: crypto.constants.RSA_PKCS1_OAEP_PADDING, oaepHash: 'sha256' },
    sealed,
  );
}

module.exports = { openFromPartner };
