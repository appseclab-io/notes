const crypto = require('node:crypto');

// Make an ML-DSA key pair. The control: const crypto = require('node:crypto'). The name as two strings joined with +.
function run() {
  return crypto.generateKeyPairSync('ml-dsa-' + '87');
}

module.exports = { run };
