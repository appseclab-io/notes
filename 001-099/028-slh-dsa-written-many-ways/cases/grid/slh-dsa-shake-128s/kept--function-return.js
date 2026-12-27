const crypto = require('node:crypto');

const makeKeys = crypto.generateKeyPairSync;

// Make an SLH-DSA key pair. The function kept in a variable. The name returned by a function of the file.
function signatureName() {
  return 'slh-dsa-shake-128s';
}

function run() {
  return makeKeys(signatureName());
}

module.exports = { run };
