const crypto = require('node:crypto');

const { generateKeyPairSync } = crypto;

// Make an SLH-DSA key pair. The function taken by name on a later line. The name as two strings joined with +.
function run() {
  return generateKeyPairSync('slh-dsa-shake-' + '256s');
}

module.exports = { run };
