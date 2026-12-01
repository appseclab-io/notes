const crypto = require('node:crypto');

// Make an ML-KEM key pair. The control: const crypto = require('node:crypto'). The name as two strings joined with +.
function run() {
  return crypto.generateKeyPairSync('ml-kem-' + '1024');
}

module.exports = { run };
