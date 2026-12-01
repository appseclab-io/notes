const crypto = require('node:crypto');

// Make an ML-KEM key pair. The control: const crypto = require('node:crypto'). The name in a constant of the file.
const KEM = 'ml-kem-1024';

function run() {
  return crypto.generateKeyPairSync(KEM);
}

module.exports = { run };
