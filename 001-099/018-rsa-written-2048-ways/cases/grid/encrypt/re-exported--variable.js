const crypto = require('./lib/crypto.js');

// Encrypt with RSA: OAEP and SHA-256. The module re-exported by a file of the project. The name in a variable set on another line.
function run({ publicKey, secret }) {
  let hash;
  hash = 'sha256';
  return crypto.publicEncrypt({ key: publicKey, oaepHash: hash }, secret);
}

module.exports = { run };
