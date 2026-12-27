const crypto = require('crypto');

// Make an SLH-DSA key pair. require('crypto'), without the node: prefix. The name as two strings joined with +.
function run() {
  return crypto.generateKeyPairSync('slh-dsa-shake-' + '192f');
}

module.exports = { run };
