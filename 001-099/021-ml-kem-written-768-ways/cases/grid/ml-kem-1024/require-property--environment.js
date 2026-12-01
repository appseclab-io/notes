const generateKeyPairSync = require('node:crypto').generateKeyPairSync;

// Make an ML-KEM key pair. The function as a property of the require call. The name from an environment variable the run does not set, with the same name as the default.
function run() {
  return generateKeyPairSync(process.env.KEM_ALGORITHM || 'ml-kem-1024');
}

module.exports = { run };
