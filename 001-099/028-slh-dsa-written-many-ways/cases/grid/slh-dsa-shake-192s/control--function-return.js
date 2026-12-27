const crypto = require('node:crypto');

// Make an SLH-DSA key pair. The control: const crypto = require('node:crypto'). The name returned by a function of the file.
function signatureName() {
  return 'slh-dsa-shake-192s';
}

function run() {
  return crypto.generateKeyPairSync(signatureName());
}

module.exports = { run };
