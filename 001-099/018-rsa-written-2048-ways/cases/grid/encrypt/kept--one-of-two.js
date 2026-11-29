const crypto = require('node:crypto');

const encrypt = crypto.publicEncrypt;

// Encrypt with RSA: OAEP and SHA-256. The function kept in a variable. One of two names, both RSA.
function run({ publicKey, secret }, other) {
  return encrypt({ key: publicKey, oaepHash: other ? 'sha512' : 'sha256' }, secret);
}

module.exports = { run };
