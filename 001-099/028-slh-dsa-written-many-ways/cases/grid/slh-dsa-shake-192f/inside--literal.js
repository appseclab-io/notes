// Make an SLH-DSA key pair. require inside the function. The control: the name written in the call.
function run() {
  const crypto = require('node:crypto');
  return crypto.generateKeyPairSync('slh-dsa-shake-192f');
}

module.exports = { run };
