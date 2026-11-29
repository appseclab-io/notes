// Encrypt with RSA: OAEP and SHA-256. require inside the function. The control: written in the call.
function run({ publicKey, secret }) {
  const crypto = require('node:crypto');
  return crypto.publicEncrypt({ key: publicKey, oaepHash: 'sha256' }, secret);
}

module.exports = { run };
