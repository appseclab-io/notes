const crypto = require('./lib/crypto.js');

// Make an ML-KEM key pair. The module re-exported by a file of the project. The control: the name written in the call.
function run() {
  return crypto.generateKeyPairSync('ml-kem-1024');
}

module.exports = { run };
