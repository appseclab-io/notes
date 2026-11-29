// Encrypt with RSA: OAEP and SHA-256. require inside the function. One of two names, both RSA.
function run({ publicKey, secret }, other) {
  const crypto = require('node:crypto');
  return crypto.publicEncrypt({ key: publicKey, oaepHash: other ? 'sha512' : 'sha256' }, secret);
}

module.exports = { run };
