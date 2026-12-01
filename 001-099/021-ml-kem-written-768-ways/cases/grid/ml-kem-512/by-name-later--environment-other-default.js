const crypto = require('node:crypto');

const { generateKeyPairSync } = crypto;

// Make an ML-KEM key pair. The function taken by name on a later line. The name from an environment variable the run sets. The default in the code is another level.
function run() {
  return generateKeyPairSync(process.env.KEM_ALGORITHM || 'ml-kem-1024');
}

module.exports = { run };
