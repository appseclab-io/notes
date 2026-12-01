const crypto = require('./lib/crypto.js');

// Make an ML-KEM key pair. The module re-exported by a file of the project. The name in a constant of the file.
const KEM = 'ml-kem-1024';

function run() {
  return crypto.generateKeyPairSync(KEM);
}

module.exports = { run };
