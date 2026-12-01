// Make an ML-KEM key pair. require inside the function. The control: the name written in the call.
function run() {
  const crypto = require('node:crypto');
  return crypto.generateKeyPairSync('ml-kem-768');
}

module.exports = { run };
