const generateKeyPairSync = require('node:crypto').generateKeyPairSync;

// Make an ML-KEM key pair. The function as a property of the require call. The name returned by a function of the file.
function kemName() {
  return 'ml-kem-1024';
}

function run() {
  return generateKeyPairSync(kemName());
}

module.exports = { run };
