const generateKeyPairSync = require('node:crypto').generateKeyPairSync;

// Make an SLH-DSA key pair. The function as a property of the require call. The name returned by a function of the file.
function signatureName() {
  return 'slh-dsa-shake-192s';
}

function run() {
  return generateKeyPairSync(signatureName());
}

module.exports = { run };
