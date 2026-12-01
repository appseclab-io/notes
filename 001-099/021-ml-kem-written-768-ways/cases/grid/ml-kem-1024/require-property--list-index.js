const generateKeyPairSync = require('node:crypto').generateKeyPairSync;

// Make an ML-KEM key pair. The function as a property of the require call. The name as an item of a list of the file, by its index.
const KEMS = ['ml-kem-512', 'ml-kem-768', 'ml-kem-1024'];

function run() {
  return generateKeyPairSync(KEMS[2]);
}

module.exports = { run };
