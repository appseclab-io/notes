const crypto = require('crypto');

// Encrypt with RSA: OAEP and SHA-256. require('crypto'), without the node: prefix. The options spread from defaults.
const BASE = { oaepHash: 'sha256' };

function run({ publicKey, secret }) {
  return crypto.publicEncrypt({ ...BASE, key: publicKey }, secret);
}

module.exports = { run };
