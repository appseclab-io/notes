// Encrypt with RSA: OAEP and SHA-256. require inside the function. The options under a name.
function run({ publicKey, secret }) {
  const crypto = require('node:crypto');
  const options = { key: publicKey, oaepHash: 'sha256' };
  return crypto.publicEncrypt(options, secret);
}

module.exports = { run };
