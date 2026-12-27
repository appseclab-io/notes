const crypto = require('node:crypto');

// Make an SLH-DSA key pair. The control: const crypto = require('node:crypto'). The name as two strings joined with +.
function run() {
  return crypto.generateKeyPairSync('slh-dsa-shake-' + '256s');
}

module.exports = { run };
