const { CompactEncrypt } = require('jose');

// 19. An encrypted token (JWE) through a library: RSA-OAEP-256 carries the content key
function encryptClaims(publicKey, claims) {
  return new CompactEncrypt(Buffer.from(JSON.stringify(claims)))
    .setProtectedHeader({ alg: 'RSA-OAEP-256', enc: 'A256GCM' })
    .encrypt(publicKey);
}

module.exports = { encryptClaims };
