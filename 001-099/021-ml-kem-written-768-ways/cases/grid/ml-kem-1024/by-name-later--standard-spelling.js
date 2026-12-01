const crypto = require('node:crypto');

const { generateKeyPairSync } = crypto;

// Make an ML-KEM key pair. The function taken by name on a later line. The name as the standard writes it, turned to lower case in the call.
function run() {
  return generateKeyPairSync('ML-KEM-1024'.toLowerCase());
}

module.exports = { run };
