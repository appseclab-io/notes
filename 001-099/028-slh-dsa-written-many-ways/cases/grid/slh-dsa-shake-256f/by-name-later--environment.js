const crypto = require('node:crypto');

const { generateKeyPairSync } = crypto;

// Make an SLH-DSA key pair. The function taken by name on a later line. The name from an environment variable the run does not set, with the same name as the default.
function run() {
  return generateKeyPairSync(process.env.SIGNATURE_ALGORITHM || 'slh-dsa-shake-256f');
}

module.exports = { run };
