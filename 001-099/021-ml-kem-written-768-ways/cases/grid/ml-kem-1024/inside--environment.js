// Make an ML-KEM key pair. require inside the function. The name from an environment variable the run does not set, with the same name as the default.
function run() {
  const crypto = require('node:crypto');
  return crypto.generateKeyPairSync(process.env.KEM_ALGORITHM || 'ml-kem-1024');
}

module.exports = { run };
