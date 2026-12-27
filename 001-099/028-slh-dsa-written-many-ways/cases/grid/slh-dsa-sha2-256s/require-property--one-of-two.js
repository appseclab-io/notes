const generateKeyPairSync = require('node:crypto').generateKeyPairSync;

// Make an SLH-DSA key pair. The function as a property of the require call. One of two names, by a flag the run leaves unset.
function run(_input, fallback) {
  return generateKeyPairSync(fallback ? 'slh-dsa-sha2-192s' : 'slh-dsa-sha2-256s');
}

module.exports = { run };
