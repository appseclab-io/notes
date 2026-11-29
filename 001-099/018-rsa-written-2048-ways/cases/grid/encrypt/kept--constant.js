const crypto = require('node:crypto');

const encrypt = crypto.publicEncrypt;

// Encrypt with RSA: OAEP and SHA-256. The function kept in a variable. The name in a constant of the file.
const OAEP_HASH = 'sha256';

function run({ publicKey, secret }) {
  return encrypt({ key: publicKey, oaepHash: OAEP_HASH }, secret);
}

module.exports = { run };
