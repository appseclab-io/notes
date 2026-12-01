const crypto = require('node:crypto');

const makeKeys = crypto.generateKeyPairSync;

// Make an ML-KEM key pair. The function kept in a variable. The name in a constant of the file.
const KEM = 'ml-kem-1024';

function run() {
  return makeKeys(KEM);
}

module.exports = { run };
