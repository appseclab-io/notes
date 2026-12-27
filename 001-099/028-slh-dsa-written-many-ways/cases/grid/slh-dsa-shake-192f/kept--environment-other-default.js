const crypto = require('node:crypto');

const makeKeys = crypto.generateKeyPairSync;

// Make an SLH-DSA key pair. The function kept in a variable. The name from an environment variable the run sets. The default in the code is another level.
function run() {
  return makeKeys(process.env.SIGNATURE_ALGORITHM || 'slh-dsa-shake-128f');
}

module.exports = { run };
