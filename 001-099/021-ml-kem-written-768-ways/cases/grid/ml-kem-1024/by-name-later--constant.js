const crypto = require('node:crypto');

const { generateKeyPairSync } = crypto;

// Make an ML-KEM key pair. The function taken by name on a later line. The name in a constant of the file.
const KEM = 'ml-kem-1024';

function run() {
  return generateKeyPairSync(KEM);
}

module.exports = { run };
