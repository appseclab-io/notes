// Make an ML-KEM key pair. No name for the module: the require call used in place. The name looked up in an object of the file, by its NIST category.
const KEM_BY_CATEGORY = { 1: 'ml-kem-512', 3: 'ml-kem-768', 5: 'ml-kem-1024' };

function run() {
  return require('node:crypto').generateKeyPairSync(KEM_BY_CATEGORY[1]);
}

module.exports = { run };
