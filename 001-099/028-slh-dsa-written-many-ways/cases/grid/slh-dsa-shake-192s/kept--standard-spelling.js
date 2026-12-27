const crypto = require('node:crypto');

const makeKeys = crypto.generateKeyPairSync;

// Make an SLH-DSA key pair. The function kept in a variable. The name as the standard writes it, turned to lower case in the call.
function run() {
  return makeKeys('SLH-DSA-SHAKE-192s'.toLowerCase());
}

module.exports = { run };
