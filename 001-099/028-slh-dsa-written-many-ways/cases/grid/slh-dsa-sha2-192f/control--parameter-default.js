const crypto = require('node:crypto');

// Make an SLH-DSA key pair. The control: const crypto = require('node:crypto'). The name in a parameter with a default value.
function run(_input, type = 'slh-dsa-sha2-192f') {
  return crypto.generateKeyPairSync(type);
}

module.exports = { run };
