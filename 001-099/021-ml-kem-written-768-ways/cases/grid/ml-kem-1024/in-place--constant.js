// Make an ML-KEM key pair. No name for the module: the require call used in place. The name in a constant of the file.
const KEM = 'ml-kem-1024';

function run() {
  return require('node:crypto').generateKeyPairSync(KEM);
}

module.exports = { run };
