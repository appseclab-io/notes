const crypto = require('crypto');

// Make an SLH-DSA key pair. require('crypto'), without the node: prefix. The control: the name written in the call.
function run() {
  return crypto.generateKeyPairSync('slh-dsa-shake-128s');
}

module.exports = { run };
