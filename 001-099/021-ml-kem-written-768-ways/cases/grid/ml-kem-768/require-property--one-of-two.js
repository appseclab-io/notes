const generateKeyPairSync = require('node:crypto').generateKeyPairSync;

// Make an ML-KEM key pair. The function as a property of the require call. One of two names, by a flag the run leaves unset.
function run(_input, fallback) {
  return generateKeyPairSync(fallback ? 'ml-kem-512' : 'ml-kem-768');
}

module.exports = { run };
