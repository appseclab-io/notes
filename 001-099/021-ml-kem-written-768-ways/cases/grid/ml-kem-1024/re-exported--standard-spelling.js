const crypto = require('./lib/crypto.js');

// Make an ML-KEM key pair. The module re-exported by a file of the project. The name as the standard writes it, turned to lower case in the call.
function run() {
  return crypto.generateKeyPairSync('ML-KEM-1024'.toLowerCase());
}

module.exports = { run };
