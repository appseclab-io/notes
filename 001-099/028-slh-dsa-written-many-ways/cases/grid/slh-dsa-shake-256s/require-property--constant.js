const generateKeyPairSync = require('node:crypto').generateKeyPairSync;

// Make an SLH-DSA key pair. The function as a property of the require call. The name in a constant of the file.
const SIGNATURE = 'slh-dsa-shake-256s';

function run() {
  return generateKeyPairSync(SIGNATURE);
}

module.exports = { run };
