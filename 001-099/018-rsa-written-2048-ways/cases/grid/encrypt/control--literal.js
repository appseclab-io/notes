const crypto = require('node:crypto');

// Encrypt with RSA: OAEP and SHA-256. The control: const crypto = require('node:crypto'). The control: written in the call.
function run({ publicKey, secret }) {
  return crypto.publicEncrypt({ key: publicKey, oaepHash: 'sha256' }, secret);
}

module.exports = { run };
