const crypto = require('node:crypto');

const makeKeys = crypto.generateKeyPairSync;

// Make an SLH-DSA key pair. The function kept in a variable. The name in a parameter with a default value.
function run(_input, type = 'slh-dsa-shake-192s') {
  return makeKeys(type);
}

module.exports = { run };
