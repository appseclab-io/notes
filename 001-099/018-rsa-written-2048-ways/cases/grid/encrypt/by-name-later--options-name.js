const crypto = require('node:crypto');

const { publicEncrypt } = crypto;

// Encrypt with RSA: OAEP and SHA-256. The function taken by name on a later line. The options under a name.
function run({ publicKey, secret }) {
  const options = { key: publicKey, oaepHash: 'sha256' };
  return publicEncrypt(options, secret);
}

module.exports = { run };
