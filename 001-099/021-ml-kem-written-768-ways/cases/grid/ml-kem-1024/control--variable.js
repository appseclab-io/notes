const crypto = require('node:crypto');

// Make an ML-KEM key pair. The control: const crypto = require('node:crypto'). The name in a variable set on another line.
function run() {
  let type;
  type = 'ml-kem-1024';
  return crypto.generateKeyPairSync(type);
}

module.exports = { run };
