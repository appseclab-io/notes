const crypto = require('crypto');

// Encrypt with RSA: OAEP and SHA-256. require('crypto'), without the node: prefix. The options returned by a function.
function sealOptions(key) {
  return { key, oaepHash: 'sha256' };
}

function run({ publicKey, secret }) {
  return crypto.publicEncrypt(sealOptions(publicKey), secret);
}

module.exports = { run };
