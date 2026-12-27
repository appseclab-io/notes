const generateKeyPairSync = require('node:crypto').generateKeyPairSync;

// Make an SLH-DSA key pair. The function as a property of the require call. The name looked up in an object of the file, by its NIST category.
const SIGNATURE_BY_CATEGORY = { 1: 'slh-dsa-shake-128f', 3: 'slh-dsa-shake-192f', 5: 'slh-dsa-shake-256f' };

function run() {
  return generateKeyPairSync(SIGNATURE_BY_CATEGORY[3]);
}

module.exports = { run };
