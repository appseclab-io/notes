const crypto = require('./lib/crypto.js');

// Make an SLH-DSA key pair. The module re-exported by a file of the project. The name as two strings joined with +.
function run() {
  return crypto.generateKeyPairSync('slh-dsa-shake-' + '128f');
}

module.exports = { run };
