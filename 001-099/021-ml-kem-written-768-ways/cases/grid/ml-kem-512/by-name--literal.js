const { generateKeyPairSync } = require('node:crypto');

// Make an ML-KEM key pair. The function taken by name from the module. The control: the name written in the call.
function run() {
  return generateKeyPairSync('ml-kem-512');
}

module.exports = { run };
