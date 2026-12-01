const crypto = require('crypto');

// Make an ML-KEM key pair. require('crypto'), without the node: prefix. The name as the standard writes it, turned to lower case in the call.
function run() {
  return crypto.generateKeyPairSync('ML-KEM-1024'.toLowerCase());
}

module.exports = { run };
