// Encrypt with RSA: OAEP and SHA-256. require inside the function. The name in a constant inside the function.
function run({ publicKey, secret }) {
  const crypto = require('node:crypto');
  const hash = 'sha256';
  return crypto.publicEncrypt({ key: publicKey, oaepHash: hash }, secret);
}

module.exports = { run };
