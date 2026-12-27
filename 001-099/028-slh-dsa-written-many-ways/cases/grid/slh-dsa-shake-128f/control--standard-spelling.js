const crypto = require('node:crypto');

// Make an SLH-DSA key pair. The control: const crypto = require('node:crypto'). The name as the standard writes it, turned to lower case in the call.
function run() {
  return crypto.generateKeyPairSync('SLH-DSA-SHAKE-128f'.toLowerCase());
}

module.exports = { run };
