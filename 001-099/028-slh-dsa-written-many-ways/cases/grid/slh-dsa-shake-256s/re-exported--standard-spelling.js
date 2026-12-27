const crypto = require('./lib/crypto.js');

// Make an SLH-DSA key pair. The module re-exported by a file of the project. The name as the standard writes it, turned to lower case in the call.
function run() {
  return crypto.generateKeyPairSync('SLH-DSA-SHAKE-256s'.toLowerCase());
}

module.exports = { run };
