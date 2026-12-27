const crypto = require('node:crypto');

const { generateKeyPairSync } = crypto;

// Make an SLH-DSA key pair. The function taken by name on a later line. The name in a constant of the file.
const SIGNATURE = 'slh-dsa-shake-128s';

function run() {
  return generateKeyPairSync(SIGNATURE);
}

module.exports = { run };
