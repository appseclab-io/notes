const crypto = require('node:crypto');

const { publicEncrypt } = crypto;

// Encrypt with RSA: OAEP and SHA-256. The function taken by name on a later line. The name in a parameter with a default value.
function run({ publicKey, secret }, hash = 'sha256') {
  return publicEncrypt({ key: publicKey, oaepHash: hash }, secret);
}

module.exports = { run };
