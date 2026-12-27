const generateKeyPairSync = require('node:crypto').generateKeyPairSync;

// Make an SLH-DSA key pair. The function as a property of the require call. The name in a constant of the file.
const SIGNATURE = 'slh-dsa-shake-192f';

function run() {
  return generateKeyPairSync(SIGNATURE);
}

module.exports = { run };
