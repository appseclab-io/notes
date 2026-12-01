const crypto = require('node:crypto');

const makeKeys = crypto.generateKeyPairSync;

// Make an ML-KEM key pair. The function kept in a variable. The control: the name written in the call.
function run() {
  return makeKeys('ml-kem-1024');
}

module.exports = { run };
