const crypto = require('crypto');

// Encrypt with RSA: OAEP and SHA-256. require('crypto'), without the node: prefix. The name in a constant of the file.
const OAEP_HASH = 'sha256';

function run({ publicKey, secret }) {
  return crypto.publicEncrypt({ key: publicKey, oaepHash: OAEP_HASH }, secret);
}

module.exports = { run };
