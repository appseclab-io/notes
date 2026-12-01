const crypto = require('node:crypto');

const { generateKeyPairSync } = crypto;

// Make an ML-KEM key pair. The function taken by name on a later line. The control: the name written in the call.
function run() {
  return generateKeyPairSync('ml-kem-512');
}

module.exports = { run };
