// Encrypt with RSA: OAEP and SHA-256. require inside the function. The options spread from defaults.
const BASE = { oaepHash: 'sha256' };

function run({ publicKey, secret }) {
  const crypto = require('node:crypto');
  return crypto.publicEncrypt({ ...BASE, key: publicKey }, secret);
}

module.exports = { run };
