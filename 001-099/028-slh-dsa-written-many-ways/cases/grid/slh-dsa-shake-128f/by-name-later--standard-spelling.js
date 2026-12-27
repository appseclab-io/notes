const crypto = require('node:crypto');

const { generateKeyPairSync } = crypto;

// Make an SLH-DSA key pair. The function taken by name on a later line. The name as the standard writes it, turned to lower case in the call.
function run() {
  return generateKeyPairSync('SLH-DSA-SHAKE-128f'.toLowerCase());
}

module.exports = { run };
