const crypto = require('node:crypto');

// Make an ML-DSA key pair. The control: const crypto = require('node:crypto'). The name as an item of a list of the file, by its index.
const SIGNATURES = ['ml-dsa-44', 'ml-dsa-65', 'ml-dsa-87'];

function run() {
  return crypto.generateKeyPairSync(SIGNATURES[0]);
}

module.exports = { run };
