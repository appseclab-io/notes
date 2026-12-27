const { generateKeyPairSync } = require('node:crypto');

// Make an SLH-DSA key pair. The function taken by name from the module. The name from an environment variable the run does not set, with the same name as the default.
function run() {
  return generateKeyPairSync(process.env.SIGNATURE_ALGORITHM || 'slh-dsa-shake-128s');
}

module.exports = { run };
