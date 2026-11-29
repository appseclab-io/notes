const crypto = require('node:crypto');

const encrypt = crypto.publicEncrypt;

// Encrypt with RSA: OAEP and SHA-256. The function kept in a variable. The name as two strings joined with +.
function run({ publicKey, secret }) {
  return encrypt({ key: publicKey, oaepHash: 'sha' + '256' }, secret);
}

module.exports = { run };
