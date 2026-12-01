const crypto = require('node:crypto');

const { generateKeyPairSync } = crypto;

// Make an ML-KEM key pair. The function taken by name on a later line. The name looked up in an object of the file, by its NIST category.
const KEM_BY_CATEGORY = { 1: 'ml-kem-512', 3: 'ml-kem-768', 5: 'ml-kem-1024' };

function run() {
  return generateKeyPairSync(KEM_BY_CATEGORY[1]);
}

module.exports = { run };
