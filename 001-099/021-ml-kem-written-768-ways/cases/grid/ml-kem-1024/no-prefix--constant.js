const crypto = require('crypto');

// Make an ML-KEM key pair. require('crypto'), without the node: prefix. The name in a constant of the file.
const KEM = 'ml-kem-1024';

function run() {
  return crypto.generateKeyPairSync(KEM);
}

module.exports = { run };
