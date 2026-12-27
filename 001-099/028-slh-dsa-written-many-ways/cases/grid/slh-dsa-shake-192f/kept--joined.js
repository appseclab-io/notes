const crypto = require('node:crypto');

const makeKeys = crypto.generateKeyPairSync;

// Make an SLH-DSA key pair. The function kept in a variable. The name as two strings joined with +.
function run() {
  return makeKeys('slh-dsa-shake-' + '192f');
}

module.exports = { run };
