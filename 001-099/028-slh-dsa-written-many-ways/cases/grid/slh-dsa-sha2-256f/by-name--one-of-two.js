const { generateKeyPairSync } = require('node:crypto');

// Make an SLH-DSA key pair. The function taken by name from the module. One of two names, by a flag the run leaves unset.
function run(_input, fallback) {
  return generateKeyPairSync(fallback ? 'slh-dsa-sha2-192f' : 'slh-dsa-sha2-256f');
}

module.exports = { run };
