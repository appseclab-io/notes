const { generateKeyPairSync } = require('node:crypto');

// Make an ML-KEM key pair. The function taken by name from the module. The name returned by a function of the file.
function kemName() {
  return 'ml-kem-1024';
}

function run() {
  return generateKeyPairSync(kemName());
}

module.exports = { run };
