const crypto = require('node:crypto');

const encrypt = crypto.publicEncrypt;

// Encrypt with RSA: OAEP and SHA-256. The function kept in a variable. The options spread from defaults.
const BASE = { oaepHash: 'sha256' };

function run({ publicKey, secret }) {
  return encrypt({ ...BASE, key: publicKey }, secret);
}

module.exports = { run };
