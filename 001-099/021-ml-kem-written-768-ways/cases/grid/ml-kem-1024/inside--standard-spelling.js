// Make an ML-KEM key pair. require inside the function. The name as the standard writes it, turned to lower case in the call.
function run() {
  const crypto = require('node:crypto');
  return crypto.generateKeyPairSync('ML-KEM-1024'.toLowerCase());
}

module.exports = { run };
