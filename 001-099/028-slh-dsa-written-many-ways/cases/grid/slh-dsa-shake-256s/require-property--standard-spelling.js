const generateKeyPairSync = require('node:crypto').generateKeyPairSync;

// Make an SLH-DSA key pair. The function as a property of the require call. The name as the standard writes it, turned to lower case in the call.
function run() {
  return generateKeyPairSync('SLH-DSA-SHAKE-256s'.toLowerCase());
}

module.exports = { run };
