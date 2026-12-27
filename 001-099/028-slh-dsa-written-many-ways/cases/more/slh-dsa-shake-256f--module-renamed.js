const nodeCrypto = require('node:crypto');

// Make an SLH-DSA key pair. The module under another name. The control: the name written in the call.
function run() {
  return nodeCrypto.generateKeyPairSync('slh-dsa-shake-256f');
}

module.exports = { run };
