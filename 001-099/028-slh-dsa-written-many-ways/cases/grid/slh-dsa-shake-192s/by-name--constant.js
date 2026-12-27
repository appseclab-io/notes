const { generateKeyPairSync } = require('node:crypto');

// Make an SLH-DSA key pair. The function taken by name from the module. The name in a constant of the file.
const SIGNATURE = 'slh-dsa-shake-192s';

function run() {
  return generateKeyPairSync(SIGNATURE);
}

module.exports = { run };
