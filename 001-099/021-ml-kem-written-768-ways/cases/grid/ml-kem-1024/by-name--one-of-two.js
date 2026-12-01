const { generateKeyPairSync } = require('node:crypto');

// Make an ML-KEM key pair. The function taken by name from the module. One of two names, by a flag the run leaves unset.
function run(_input, fallback) {
  return generateKeyPairSync(fallback ? 'ml-kem-768' : 'ml-kem-1024');
}

module.exports = { run };
