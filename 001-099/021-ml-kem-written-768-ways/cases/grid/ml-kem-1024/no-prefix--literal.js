const crypto = require('crypto');

// Make an ML-KEM key pair. require('crypto'), without the node: prefix. The control: the name written in the call.
function run() {
  return crypto.generateKeyPairSync('ml-kem-1024');
}

module.exports = { run };
