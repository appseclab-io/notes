// Make an ML-KEM key pair. require inside the function. The name as an item of a list of the file, by its index.
const KEMS = ['ml-kem-512', 'ml-kem-768', 'ml-kem-1024'];

function run() {
  const crypto = require('node:crypto');
  return crypto.generateKeyPairSync(KEMS[0]);
}

module.exports = { run };
