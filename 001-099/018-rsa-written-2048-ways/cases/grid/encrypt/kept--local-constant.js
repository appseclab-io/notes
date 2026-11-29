const crypto = require('node:crypto');

const encrypt = crypto.publicEncrypt;

// Encrypt with RSA: OAEP and SHA-256. The function kept in a variable. The name in a constant inside the function.
function run({ publicKey, secret }) {
  const hash = 'sha256';
  return encrypt({ key: publicKey, oaepHash: hash }, secret);
}

module.exports = { run };
