const crypto = require('node:crypto');

// Encrypt with RSA: OAEP and SHA-256. The control: const crypto = require('node:crypto'). The options spread from defaults.
const BASE = { oaepHash: 'sha256' };

function run({ publicKey, secret }) {
  return crypto.publicEncrypt({ ...BASE, key: publicKey }, secret);
}

module.exports = { run };
