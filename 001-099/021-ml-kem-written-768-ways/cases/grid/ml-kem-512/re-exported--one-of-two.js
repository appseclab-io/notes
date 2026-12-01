const crypto = require('./lib/crypto.js');

// Make an ML-KEM key pair. The module re-exported by a file of the project. One of two names, by a flag the run leaves unset.
function run(_input, fallback) {
  return crypto.generateKeyPairSync(fallback ? 'ml-kem-1024' : 'ml-kem-512');
}

module.exports = { run };
