const crypto = require('node:crypto');

const encrypt = crypto.publicEncrypt;

// Encrypt with RSA: OAEP and SHA-256. The function kept in a variable. The options under a name.
function run({ publicKey, secret }) {
  const options = { key: publicKey, oaepHash: 'sha256' };
  return encrypt(options, secret);
}

module.exports = { run };
