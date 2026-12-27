const generateKeyPairSync = require('node:crypto').generateKeyPairSync;

// Make an SLH-DSA key pair. The function as a property of the require call. The name from an environment variable the run sets. The default in the code is another level.
function run() {
  return generateKeyPairSync(process.env.SIGNATURE_ALGORITHM || 'slh-dsa-shake-192f');
}

module.exports = { run };
