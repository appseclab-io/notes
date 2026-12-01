const crypto = require('node:crypto');

const makeKeys = crypto.generateKeyPairSync;

// Make an ML-KEM key pair. The function kept in a variable. The name as two strings joined with +.
function run() {
  return makeKeys('ml-kem-' + '1024');
}

module.exports = { run };
