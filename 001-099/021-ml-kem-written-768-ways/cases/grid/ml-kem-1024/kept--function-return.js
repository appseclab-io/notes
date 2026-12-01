const crypto = require('node:crypto');

const makeKeys = crypto.generateKeyPairSync;

// Make an ML-KEM key pair. The function kept in a variable. The name returned by a function of the file.
function kemName() {
  return 'ml-kem-1024';
}

function run() {
  return makeKeys(kemName());
}

module.exports = { run };
