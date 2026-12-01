const crypto = require('node:crypto');

const makeKeys = crypto.generateKeyPairSync;

// Make an ML-KEM key pair. The function kept in a variable. One of two names, by a flag the run leaves unset.
function run(_input, fallback) {
  return makeKeys(fallback ? 'ml-kem-1024' : 'ml-kem-512');
}

module.exports = { run };
