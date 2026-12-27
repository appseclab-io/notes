const crypto = require('node:crypto');

// The sets of category 1 are the ones this service stopped making.
const REFUSED = ['slh-dsa-sha2-128s', 'slh-dsa-sha2-128f', 'slh-dsa-shake-128s', 'slh-dsa-shake-128f'];

function run({ requested }) {
  if (REFUSED.includes(requested)) throw new Error('refused');
  return crypto.generateKeyPairSync('slh-dsa-sha2-256s');
}

module.exports = { run };
