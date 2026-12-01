const crypto = require('crypto');

// Make an ML-KEM key pair. require('crypto'), without the node: prefix. The name as an item of a list of the file, by its index.
const KEMS = ['ml-kem-512', 'ml-kem-768', 'ml-kem-1024'];

function run() {
  return crypto.generateKeyPairSync(KEMS[1]);
}

module.exports = { run };
