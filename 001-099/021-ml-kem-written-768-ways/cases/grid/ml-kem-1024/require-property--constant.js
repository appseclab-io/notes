const generateKeyPairSync = require('node:crypto').generateKeyPairSync;

// Make an ML-KEM key pair. The function as a property of the require call. The name in a constant of the file.
const KEM = 'ml-kem-1024';

function run() {
  return generateKeyPairSync(KEM);
}

module.exports = { run };
