const crypto = require('node:crypto');

// Make an ML-DSA key pair. The control: const crypto = require('node:crypto'). The name from an environment variable the run does not set, with the same name as the default.
function run() {
  return crypto.generateKeyPairSync(process.env.SIGNATURE_ALGORITHM || 'ml-dsa-65');
}

module.exports = { run };
