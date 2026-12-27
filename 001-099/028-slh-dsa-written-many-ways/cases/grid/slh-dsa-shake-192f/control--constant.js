const crypto = require('node:crypto');

// Make an SLH-DSA key pair. The control: const crypto = require('node:crypto'). The name in a constant of the file.
const SIGNATURE = 'slh-dsa-shake-192f';

function run() {
  return crypto.generateKeyPairSync(SIGNATURE);
}

module.exports = { run };
