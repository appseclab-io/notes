const crypto = require('node:crypto');

// Make an ML-KEM key pair. The control: const crypto = require('node:crypto'). One of two names, by a flag the run leaves unset.
function run(_input, fallback) {
  return crypto.generateKeyPairSync(fallback ? 'ml-kem-1024' : 'ml-kem-512');
}

module.exports = { run };
