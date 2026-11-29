const crypto = require('./lib/crypto.js');

// Encrypt with RSA: OAEP and SHA-256. The module re-exported by a file of the project. The control: written in the call.
function run({ publicKey, secret }) {
  return crypto.publicEncrypt({ key: publicKey, oaepHash: 'sha256' }, secret);
}

module.exports = { run };
