const crypto = require('node:crypto');

// Make an ML-DSA key pair. The control: const crypto = require('node:crypto'). The control: the name written in the call.
function run() {
  return crypto.generateKeyPairSync('ml-dsa-65');
}

module.exports = { run };
