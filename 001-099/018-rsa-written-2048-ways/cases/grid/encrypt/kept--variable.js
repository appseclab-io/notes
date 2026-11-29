const crypto = require('node:crypto');

const encrypt = crypto.publicEncrypt;

// Encrypt with RSA: OAEP and SHA-256. The function kept in a variable. The name in a variable set on another line.
function run({ publicKey, secret }) {
  let hash;
  hash = 'sha256';
  return encrypt({ key: publicKey, oaepHash: hash }, secret);
}

module.exports = { run };
