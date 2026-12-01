const crypto = require('node:crypto');

const { generateKeyPairSync } = crypto;

// Make an ML-KEM key pair. The function taken by name on a later line. The name as an item of a list of the file, by its index.
const KEMS = ['ml-kem-512', 'ml-kem-768', 'ml-kem-1024'];

function run() {
  return generateKeyPairSync(KEMS[2]);
}

module.exports = { run };
