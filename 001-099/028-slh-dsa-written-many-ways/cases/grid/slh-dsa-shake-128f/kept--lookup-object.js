const crypto = require('node:crypto');

const makeKeys = crypto.generateKeyPairSync;

// Make an SLH-DSA key pair. The function kept in a variable. The name looked up in an object of the file, by its NIST category.
const SIGNATURE_BY_CATEGORY = { 1: 'slh-dsa-shake-128f', 3: 'slh-dsa-shake-192f', 5: 'slh-dsa-shake-256f' };

function run() {
  return makeKeys(SIGNATURE_BY_CATEGORY[1]);
}

module.exports = { run };
