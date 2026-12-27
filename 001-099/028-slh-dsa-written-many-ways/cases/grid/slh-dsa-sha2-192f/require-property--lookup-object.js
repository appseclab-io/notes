const generateKeyPairSync = require('node:crypto').generateKeyPairSync;

// Make an SLH-DSA key pair. The function as a property of the require call. The name looked up in an object of the file, by its NIST category.
const SIGNATURE_BY_CATEGORY = { 1: 'slh-dsa-sha2-128f', 3: 'slh-dsa-sha2-192f', 5: 'slh-dsa-sha2-256f' };

function run() {
  return generateKeyPairSync(SIGNATURE_BY_CATEGORY[3]);
}

module.exports = { run };
