const crypto = require('node:crypto');

// 23. The size in a constant of the same file
const KEY_BITS = 3072;

function newEncryptionKeys() {
  return crypto.generateKeyPairSync('rsa', { modulusLength: KEY_BITS });
}

module.exports = { newEncryptionKeys };
