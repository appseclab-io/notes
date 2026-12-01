const generateKeyPairSync = require('node:crypto').generateKeyPairSync;

// Make an ML-KEM key pair. The function as a property of the require call. The control: the name written in the call.
function run() {
  return generateKeyPairSync('ml-kem-1024');
}

module.exports = { run };
