const crypto = require('./lib/crypto.js');

// Make an SLH-DSA key pair. The module re-exported by a file of the project. The control: the name written in the call.
function run() {
  return crypto.generateKeyPairSync('slh-dsa-shake-128s');
}

module.exports = { run };
