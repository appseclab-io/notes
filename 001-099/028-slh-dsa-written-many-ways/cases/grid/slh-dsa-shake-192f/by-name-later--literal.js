const crypto = require('node:crypto');

const { generateKeyPairSync } = crypto;

// Make an SLH-DSA key pair. The function taken by name on a later line. The control: the name written in the call.
function run() {
  return generateKeyPairSync('slh-dsa-shake-192f');
}

module.exports = { run };
