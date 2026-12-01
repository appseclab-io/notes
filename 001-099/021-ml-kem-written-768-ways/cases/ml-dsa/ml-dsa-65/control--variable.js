const crypto = require('node:crypto');

// Make an ML-DSA key pair. The control: const crypto = require('node:crypto'). The name in a variable set on another line.
function run() {
  let type;
  type = 'ml-dsa-65';
  return crypto.generateKeyPairSync(type);
}

module.exports = { run };
