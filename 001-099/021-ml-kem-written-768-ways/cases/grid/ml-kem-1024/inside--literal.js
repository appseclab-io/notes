// Make an ML-KEM key pair. require inside the function. The control: the name written in the call.
function run() {
  const crypto = require('node:crypto');
  return crypto.generateKeyPairSync('ml-kem-1024');
}

module.exports = { run };
