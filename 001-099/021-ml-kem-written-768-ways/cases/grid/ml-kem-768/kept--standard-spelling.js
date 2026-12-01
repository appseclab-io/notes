const crypto = require('node:crypto');

const makeKeys = crypto.generateKeyPairSync;

// Make an ML-KEM key pair. The function kept in a variable. The name as the standard writes it, turned to lower case in the call.
function run() {
  return makeKeys('ML-KEM-768'.toLowerCase());
}

module.exports = { run };
