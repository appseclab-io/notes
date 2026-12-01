const crypto = require('crypto');

// Make an ML-KEM key pair. require('crypto'), without the node: prefix. The name as two strings joined with +.
function run() {
  return crypto.generateKeyPairSync('ml-kem-' + '512');
}

module.exports = { run };
