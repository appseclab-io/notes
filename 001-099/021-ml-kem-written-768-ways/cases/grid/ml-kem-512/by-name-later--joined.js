const crypto = require('node:crypto');

const { generateKeyPairSync } = crypto;

// Make an ML-KEM key pair. The function taken by name on a later line. The name as two strings joined with +.
function run() {
  return generateKeyPairSync('ml-kem-' + '512');
}

module.exports = { run };
