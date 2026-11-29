const crypto = require('node:crypto');

// Encrypt with RSA and no padding. The control: crypto.constants.NAME.
function run({ publicKey, block }) {
  return crypto.publicEncrypt({ key: publicKey, padding: crypto.constants.RSA_NO_PADDING }, block);
}

module.exports = { run };
