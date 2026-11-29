const crypto = require('node:crypto');

const encrypt = crypto.publicEncrypt;

// Encrypt with RSA: OAEP and SHA-256. The function kept in a variable. The options returned by a function.
function sealOptions(key) {
  return { key, oaepHash: 'sha256' };
}

function run({ publicKey, secret }) {
  return encrypt(sealOptions(publicKey), secret);
}

module.exports = { run };
