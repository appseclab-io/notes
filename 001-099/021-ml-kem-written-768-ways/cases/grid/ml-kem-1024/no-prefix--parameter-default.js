const crypto = require('crypto');

// Make an ML-KEM key pair. require('crypto'), without the node: prefix. The name in a parameter with a default value.
function run(_input, type = 'ml-kem-1024') {
  return crypto.generateKeyPairSync(type);
}

module.exports = { run };
