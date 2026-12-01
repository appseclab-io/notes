const generateKeyPairSync = require('node:crypto').generateKeyPairSync;

// Make an ML-KEM key pair. The function as a property of the require call. The name as the standard writes it, turned to lower case in the call.
function run() {
  return generateKeyPairSync('ML-KEM-1024'.toLowerCase());
}

module.exports = { run };
