const crypto = require('crypto');

// Make an ML-KEM key pair. require('crypto'), without the node: prefix. One of two names, by a flag the run leaves unset.
function run(_input, fallback) {
  return crypto.generateKeyPairSync(fallback ? 'ml-kem-1024' : 'ml-kem-512');
}

module.exports = { run };
