const generateKeyPairSync = require('node:crypto').generateKeyPairSync;

// Make an SLH-DSA key pair. The function as a property of the require call. The name as an item of a list of the file, by its index.
const SIGNATURES = ['slh-dsa-sha2-128f', 'slh-dsa-sha2-192f', 'slh-dsa-sha2-256f'];

function run() {
  return generateKeyPairSync(SIGNATURES[1]);
}

module.exports = { run };
