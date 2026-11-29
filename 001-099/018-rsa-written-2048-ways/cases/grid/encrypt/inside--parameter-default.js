// Encrypt with RSA: OAEP and SHA-256. require inside the function. The name in a parameter with a default value.
function run({ publicKey, secret }, hash = 'sha256') {
  const crypto = require('node:crypto');
  return crypto.publicEncrypt({ key: publicKey, oaepHash: hash }, secret);
}

module.exports = { run };
