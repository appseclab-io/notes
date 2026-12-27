const crypto = require('node:crypto');

// The sets of category 1, as a pattern.
const LOW = /^slh-dsa-(sha2|shake)-128[sf]$/;

function run({ requested }) {
  if (LOW.test(requested)) throw new Error('refused');
  return crypto.generateKeyPairSync('slh-dsa-shake-192f');
}

module.exports = { run };
