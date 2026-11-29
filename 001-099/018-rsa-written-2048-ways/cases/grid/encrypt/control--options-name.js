const crypto = require('node:crypto');

// Encrypt with RSA: OAEP and SHA-256. The control: const crypto = require('node:crypto'). The options under a name.
function run({ publicKey, secret }) {
  const options = { key: publicKey, oaepHash: 'sha256' };
  return crypto.publicEncrypt(options, secret);
}

module.exports = { run };
