const crypto = require('./lib/crypto.js');

// Make an ML-KEM key pair. The module re-exported by a file of the project. The name returned by a function of the file.
function kemName() {
  return 'ml-kem-1024';
}

function run() {
  return crypto.generateKeyPairSync(kemName());
}

module.exports = { run };
