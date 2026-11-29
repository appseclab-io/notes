const crypto = require('node:crypto');

// Encrypt with RSA: OAEP and SHA-256. The control: const crypto = require('node:crypto'). One of two names, both RSA.
function run({ publicKey, secret }, other) {
  return crypto.publicEncrypt({ key: publicKey, oaepHash: other ? 'sha512' : 'sha256' }, secret);
}

module.exports = { run };
