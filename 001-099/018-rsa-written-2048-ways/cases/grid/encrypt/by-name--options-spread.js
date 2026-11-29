const { publicEncrypt } = require('node:crypto');

// Encrypt with RSA: OAEP and SHA-256. The function taken by name from the module. The options spread from defaults.
const BASE = { oaepHash: 'sha256' };

function run({ publicKey, secret }) {
  return publicEncrypt({ ...BASE, key: publicKey }, secret);
}

module.exports = { run };
