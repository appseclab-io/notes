const crypto = require('node:crypto');

const { generateKeyPairSync } = crypto;

// Make an SLH-DSA key pair. The function taken by name on a later line. The name returned by a function of the file.
function signatureName() {
  return 'slh-dsa-shake-192f';
}

function run() {
  return generateKeyPairSync(signatureName());
}

module.exports = { run };
