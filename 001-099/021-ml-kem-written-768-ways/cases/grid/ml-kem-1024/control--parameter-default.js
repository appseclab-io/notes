const crypto = require('node:crypto');

// Make an ML-KEM key pair. The control: const crypto = require('node:crypto'). The name in a parameter with a default value.
function run(_input, type = 'ml-kem-1024') {
  return crypto.generateKeyPairSync(type);
}

module.exports = { run };
