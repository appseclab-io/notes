const crypto = require('node:crypto');

const makeKeys = crypto.generateKeyPairSync;

// Make an ML-KEM key pair. The function kept in a variable. The name from an environment variable the run does not set, with the same name as the default.
function run() {
  return makeKeys(process.env.KEM_ALGORITHM || 'ml-kem-768');
}

module.exports = { run };
