const crypto = require('node:crypto');

// Make an ML-KEM key pair. The control: const crypto = require('node:crypto'). The name returned by a function of the file.
function kemName() {
  return 'ml-kem-1024';
}

function run() {
  return crypto.generateKeyPairSync(kemName());
}

module.exports = { run };
