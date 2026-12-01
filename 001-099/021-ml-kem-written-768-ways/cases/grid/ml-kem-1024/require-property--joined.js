const generateKeyPairSync = require('node:crypto').generateKeyPairSync;

// Make an ML-KEM key pair. The function as a property of the require call. The name as two strings joined with +.
function run() {
  return generateKeyPairSync('ml-kem-' + '1024');
}

module.exports = { run };
