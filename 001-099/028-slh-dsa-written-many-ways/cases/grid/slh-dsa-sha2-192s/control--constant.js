const crypto = require('node:crypto');

// Make an SLH-DSA key pair. The control: const crypto = require('node:crypto'). The name in a constant of the file.
const SIGNATURE = 'slh-dsa-sha2-192s';

function run() {
  return crypto.generateKeyPairSync(SIGNATURE);
}

module.exports = { run };
