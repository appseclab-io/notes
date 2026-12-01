const crypto = require('./lib/crypto.js');

// Make an ML-KEM key pair. The module re-exported by a file of the project. The name in a parameter with a default value.
function run(_input, type = 'ml-kem-1024') {
  return crypto.generateKeyPairSync(type);
}

module.exports = { run };
