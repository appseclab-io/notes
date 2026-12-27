const crypto = require('crypto');

// Make an SLH-DSA key pair. require('crypto'), without the node: prefix. The name in a parameter with a default value.
function run(_input, type = 'slh-dsa-shake-256f') {
  return crypto.generateKeyPairSync(type);
}

module.exports = { run };
