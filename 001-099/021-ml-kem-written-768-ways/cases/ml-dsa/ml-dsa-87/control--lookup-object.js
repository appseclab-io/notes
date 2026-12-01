const crypto = require('node:crypto');

// Make an ML-DSA key pair. The control: const crypto = require('node:crypto'). The name looked up in an object of the file, by its NIST category.
const SIGNATURE_BY_CATEGORY = { 2: 'ml-dsa-44', 3: 'ml-dsa-65', 5: 'ml-dsa-87' };

function run() {
  return crypto.generateKeyPairSync(SIGNATURE_BY_CATEGORY[5]);
}

module.exports = { run };
