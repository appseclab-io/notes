const crypto = require('node:crypto');

// Make an ML-DSA key pair. The control: const crypto = require('node:crypto'). One of two names, by a flag the run leaves unset.
function run(_input, fallback) {
  return crypto.generateKeyPairSync(fallback ? 'ml-dsa-44' : 'ml-dsa-65');
}

module.exports = { run };
