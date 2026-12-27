const crypto = require('./lib/crypto.js');

// Make an SLH-DSA key pair. The module re-exported by a file of the project. The name looked up in an object of the file, by its NIST category.
const SIGNATURE_BY_CATEGORY = { 1: 'slh-dsa-sha2-128f', 3: 'slh-dsa-sha2-192f', 5: 'slh-dsa-sha2-256f' };

function run() {
  return crypto.generateKeyPairSync(SIGNATURE_BY_CATEGORY[1]);
}

module.exports = { run };
