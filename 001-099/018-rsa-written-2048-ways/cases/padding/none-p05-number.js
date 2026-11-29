const crypto = require('node:crypto');

// Encrypt with RSA and no padding. The number.
function run({ publicKey, block }) {
  return crypto.publicEncrypt({ key: publicKey, padding: 3 }, block);
}

module.exports = { run };
