const crypto = require('node:crypto');

const { generateKeyPairSync } = crypto;

// Make an SLH-DSA key pair. The function taken by name on a later line. The name looked up in an object of the file, by its NIST category.
const SIGNATURE_BY_CATEGORY = { 1: 'slh-dsa-shake-128s', 3: 'slh-dsa-shake-192s', 5: 'slh-dsa-shake-256s' };

function run() {
  return generateKeyPairSync(SIGNATURE_BY_CATEGORY[1]);
}

module.exports = { run };
