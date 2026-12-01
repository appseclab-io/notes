const crypto = require('node:crypto');

// A switch whose name has a level in it. The key is X25519.
const FLAGS = { ML_KEM_512_ENABLED: false };

function run() {
  if (FLAGS.ML_KEM_512_ENABLED) throw new Error('not built');
  return crypto.generateKeyPairSync('x25519');
}

module.exports = { run };
