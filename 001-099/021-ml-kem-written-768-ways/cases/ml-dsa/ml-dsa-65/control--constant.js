const crypto = require('node:crypto');

// Make an ML-DSA key pair. The control: const crypto = require('node:crypto'). The name in a constant of the file.
const SIGNATURE = 'ml-dsa-65';

function run() {
  return crypto.generateKeyPairSync(SIGNATURE);
}

module.exports = { run };
