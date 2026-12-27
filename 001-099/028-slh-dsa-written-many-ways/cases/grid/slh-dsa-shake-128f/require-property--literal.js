const generateKeyPairSync = require('node:crypto').generateKeyPairSync;

// Make an SLH-DSA key pair. The function as a property of the require call. The control: the name written in the call.
function run() {
  return generateKeyPairSync('slh-dsa-shake-128f');
}

module.exports = { run };
