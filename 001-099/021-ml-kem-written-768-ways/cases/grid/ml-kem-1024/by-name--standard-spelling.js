const { generateKeyPairSync } = require('node:crypto');

// Make an ML-KEM key pair. The function taken by name from the module. The name as the standard writes it, turned to lower case in the call.
function run() {
  return generateKeyPairSync('ML-KEM-1024'.toLowerCase());
}

module.exports = { run };
