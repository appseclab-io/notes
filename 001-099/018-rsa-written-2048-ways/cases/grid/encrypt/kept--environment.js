const crypto = require('node:crypto');

const encrypt = crypto.publicEncrypt;

// Encrypt with RSA: OAEP and SHA-256. The function kept in a variable. The name from an environment variable, with a default.
function run({ publicKey, secret }) {
  return encrypt({ key: publicKey, oaepHash: process.env.OAEP_HASH || 'sha256' }, secret);
}

module.exports = { run };
