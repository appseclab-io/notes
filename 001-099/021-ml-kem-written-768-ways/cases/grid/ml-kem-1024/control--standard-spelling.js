const crypto = require('node:crypto');

// Make an ML-KEM key pair. The control: const crypto = require('node:crypto'). The name as the standard writes it, turned to lower case in the call.
function run() {
  return crypto.generateKeyPairSync('ML-KEM-1024'.toLowerCase());
}

module.exports = { run };
