const crypto = require('./lib/crypto.js');

// Encrypt with RSA: OAEP and SHA-256. The module re-exported by a file of the project. The name in a parameter with a default value.
function run({ publicKey, secret }, hash = 'sha256') {
  return crypto.publicEncrypt({ key: publicKey, oaepHash: hash }, secret);
}

module.exports = { run };
