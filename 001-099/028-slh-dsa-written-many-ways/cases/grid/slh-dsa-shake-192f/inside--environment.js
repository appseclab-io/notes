// Make an SLH-DSA key pair. require inside the function. The name from an environment variable the run does not set, with the same name as the default.
function run() {
  const crypto = require('node:crypto');
  return crypto.generateKeyPairSync(process.env.SIGNATURE_ALGORITHM || 'slh-dsa-shake-192f');
}

module.exports = { run };
