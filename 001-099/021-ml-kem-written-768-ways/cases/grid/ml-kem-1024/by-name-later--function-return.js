const crypto = require('node:crypto');

const { generateKeyPairSync } = crypto;

// Make an ML-KEM key pair. The function taken by name on a later line. The name returned by a function of the file.
function kemName() {
  return 'ml-kem-1024';
}

function run() {
  return generateKeyPairSync(kemName());
}

module.exports = { run };
