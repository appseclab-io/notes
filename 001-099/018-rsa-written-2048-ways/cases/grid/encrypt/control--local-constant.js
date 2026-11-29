const crypto = require('node:crypto');

// Encrypt with RSA: OAEP and SHA-256. The control: const crypto = require('node:crypto'). The name in a constant inside the function.
function run({ publicKey, secret }) {
  const hash = 'sha256';
  return crypto.publicEncrypt({ key: publicKey, oaepHash: hash }, secret);
}

module.exports = { run };
