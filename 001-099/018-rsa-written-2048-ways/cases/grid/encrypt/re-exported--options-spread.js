const crypto = require('./lib/crypto.js');

// Encrypt with RSA: OAEP and SHA-256. The module re-exported by a file of the project. The options spread from defaults.
const BASE = { oaepHash: 'sha256' };

function run({ publicKey, secret }) {
  return crypto.publicEncrypt({ ...BASE, key: publicKey }, secret);
}

module.exports = { run };
