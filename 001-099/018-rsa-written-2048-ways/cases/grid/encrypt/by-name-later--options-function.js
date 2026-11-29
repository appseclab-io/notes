const crypto = require('node:crypto');

const { publicEncrypt } = crypto;

// Encrypt with RSA: OAEP and SHA-256. The function taken by name on a later line. The options returned by a function.
function sealOptions(key) {
  return { key, oaepHash: 'sha256' };
}

function run({ publicKey, secret }) {
  return publicEncrypt(sealOptions(publicKey), secret);
}

module.exports = { run };
