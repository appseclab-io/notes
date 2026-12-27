const crypto = require('node:crypto');

const makeKeys = crypto.generateKeyPairSync;

// Make an SLH-DSA key pair. The function kept in a variable. The name as an item of a list of the file, by its index.
const SIGNATURES = ['slh-dsa-shake-128s', 'slh-dsa-shake-192s', 'slh-dsa-shake-256s'];

function run() {
  return makeKeys(SIGNATURES[1]);
}

module.exports = { run };
