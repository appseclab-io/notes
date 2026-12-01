const { generateKeyPairSync } = require('node:crypto');

// Make an ML-KEM key pair. The function taken by name from the module. The name as two strings joined with +.
function run() {
  return generateKeyPairSync('ml-kem-' + '1024');
}

module.exports = { run };
