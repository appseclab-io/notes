const crypto = require('node:crypto');

const encrypt = crypto.publicEncrypt;

// Encrypt with RSA: OAEP and SHA-256. The function kept in a variable. The control: written in the call.
function run({ publicKey, secret }) {
  return encrypt({ key: publicKey, oaepHash: 'sha256' }, secret);
}

module.exports = { run };
