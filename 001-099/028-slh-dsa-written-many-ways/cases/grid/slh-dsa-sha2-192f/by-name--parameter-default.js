const { generateKeyPairSync } = require('node:crypto');

// Make an SLH-DSA key pair. The function taken by name from the module. The name in a parameter with a default value.
function run(_input, type = 'slh-dsa-sha2-192f') {
  return generateKeyPairSync(type);
}

module.exports = { run };
