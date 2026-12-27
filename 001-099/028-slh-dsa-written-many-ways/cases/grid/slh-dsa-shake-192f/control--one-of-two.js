const crypto = require('node:crypto');

// Make an SLH-DSA key pair. The control: const crypto = require('node:crypto'). One of two names, by a flag the run leaves unset.
function run(_input, fallback) {
  return crypto.generateKeyPairSync(fallback ? 'slh-dsa-shake-128f' : 'slh-dsa-shake-192f');
}

module.exports = { run };
