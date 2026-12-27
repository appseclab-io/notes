const crypto = require('node:crypto');

const makeKeys = crypto.generateKeyPairSync;

// Make an SLH-DSA key pair. The function kept in a variable. The name in a constant of the file.
const SIGNATURE = 'slh-dsa-shake-256s';

function run() {
  return makeKeys(SIGNATURE);
}

module.exports = { run };
