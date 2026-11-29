// Encrypt with RSA: OAEP and SHA-256. require inside the function. The name in a variable set on another line.
function run({ publicKey, secret }) {
  const crypto = require('node:crypto');
  let hash;
  hash = 'sha256';
  return crypto.publicEncrypt({ key: publicKey, oaepHash: hash }, secret);
}

module.exports = { run };
