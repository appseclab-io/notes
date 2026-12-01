// Make an ML-KEM key pair. No name for the module: the require call used in place. The name as an item of a list of the file, by its index.
const KEMS = ['ml-kem-512', 'ml-kem-768', 'ml-kem-1024'];

function run() {
  return require('node:crypto').generateKeyPairSync(KEMS[2]);
}

module.exports = { run };
