// Encrypt with RSA: OAEP and SHA-256. require inside the function. The name as two strings joined with +.
function run({ publicKey, secret }) {
  const crypto = require('node:crypto');
  return crypto.publicEncrypt({ key: publicKey, oaepHash: 'sha' + '256' }, secret);
}

module.exports = { run };
