const crypto = require('node:crypto');

// Make an ML-DSA key pair. The control: const crypto = require('node:crypto'). The name from an environment variable the run sets. The default in the code is another level.
function run() {
  return crypto.generateKeyPairSync(process.env.SIGNATURE_ALGORITHM || 'ml-dsa-87');
}

module.exports = { run };
