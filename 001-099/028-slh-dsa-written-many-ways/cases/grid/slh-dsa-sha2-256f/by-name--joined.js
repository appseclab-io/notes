const { generateKeyPairSync } = require('node:crypto');

// Make an SLH-DSA key pair. The function taken by name from the module. The name as two strings joined with +.
function run() {
  return generateKeyPairSync('slh-dsa-sha2-' + '256f');
}

module.exports = { run };
