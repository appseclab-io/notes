const crypto = require('crypto');

// Encrypt with RSA: OAEP and SHA-256. require('crypto'), without the node: prefix. The name in a parameter with a default value.
function run({ publicKey, secret }, hash = 'sha256') {
  return crypto.publicEncrypt({ key: publicKey, oaepHash: hash }, secret);
}

module.exports = { run };
