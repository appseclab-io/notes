const crypto = require('node:crypto');

// Make an ML-DSA key pair. The control: const crypto = require('node:crypto'). The name returned by a function of the file.
function signatureName() {
  return 'ml-dsa-44';
}

function run() {
  return crypto.generateKeyPairSync(signatureName());
}

module.exports = { run };
