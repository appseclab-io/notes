const crypto = require('node:crypto');

const { generateKeyPairSync } = crypto;

// Make an SLH-DSA key pair. The function taken by name on a later line. The name in a parameter with a default value.
function run(_input, type = 'slh-dsa-shake-128s') {
  return generateKeyPairSync(type);
}

module.exports = { run };
