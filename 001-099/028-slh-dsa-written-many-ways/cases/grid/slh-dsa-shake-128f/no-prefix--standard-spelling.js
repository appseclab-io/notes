const crypto = require('crypto');

// Make an SLH-DSA key pair. require('crypto'), without the node: prefix. The name as the standard writes it, turned to lower case in the call.
function run() {
  return crypto.generateKeyPairSync('SLH-DSA-SHAKE-128f'.toLowerCase());
}

module.exports = { run };
