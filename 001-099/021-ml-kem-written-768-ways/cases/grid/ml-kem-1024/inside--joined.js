// Make an ML-KEM key pair. require inside the function. The name as two strings joined with +.
function run() {
  const crypto = require('node:crypto');
  return crypto.generateKeyPairSync('ml-kem-' + '1024');
}

module.exports = { run };
