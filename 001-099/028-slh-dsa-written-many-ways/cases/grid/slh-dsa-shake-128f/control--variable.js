const crypto = require('node:crypto');

// Make an SLH-DSA key pair. The control: const crypto = require('node:crypto'). The name in a variable set on another line.
function run() {
  let type;
  type = 'slh-dsa-shake-128f';
  return crypto.generateKeyPairSync(type);
}

module.exports = { run };
