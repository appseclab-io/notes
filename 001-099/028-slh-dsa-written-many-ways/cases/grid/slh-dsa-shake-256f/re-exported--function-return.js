const crypto = require('./lib/crypto.js');

// Make an SLH-DSA key pair. The module re-exported by a file of the project. The name returned by a function of the file.
function signatureName() {
  return 'slh-dsa-shake-256f';
}

function run() {
  return crypto.generateKeyPairSync(signatureName());
}

module.exports = { run };
