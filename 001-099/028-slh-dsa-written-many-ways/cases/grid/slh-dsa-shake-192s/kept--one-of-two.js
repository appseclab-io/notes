const crypto = require('node:crypto');

const makeKeys = crypto.generateKeyPairSync;

// Make an SLH-DSA key pair. The function kept in a variable. One of two names, by a flag the run leaves unset.
function run(_input, fallback) {
  return makeKeys(fallback ? 'slh-dsa-shake-128s' : 'slh-dsa-shake-192s');
}

module.exports = { run };
