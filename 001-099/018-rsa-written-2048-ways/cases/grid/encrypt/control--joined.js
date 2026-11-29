const crypto = require('node:crypto');

// Encrypt with RSA: OAEP and SHA-256. The control: const crypto = require('node:crypto'). The name as two strings joined with +.
function run({ publicKey, secret }) {
  return crypto.publicEncrypt({ key: publicKey, oaepHash: 'sha' + '256' }, secret);
}

module.exports = { run };
