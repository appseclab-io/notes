// Encrypt with RSA: OAEP and SHA-256. require inside the function. The options returned by a function.
function sealOptions(key) {
  return { key, oaepHash: 'sha256' };
}

function run({ publicKey, secret }) {
  const crypto = require('node:crypto');
  return crypto.publicEncrypt(sealOptions(publicKey), secret);
}

module.exports = { run };
