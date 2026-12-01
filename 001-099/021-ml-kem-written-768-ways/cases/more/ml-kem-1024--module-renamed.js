const nodeCrypto = require('node:crypto');

// Make an ML-KEM key pair. The module under another name. The control: the name written in the call.
function run() {
  return nodeCrypto.generateKeyPairSync('ml-kem-1024');
}

module.exports = { run };
