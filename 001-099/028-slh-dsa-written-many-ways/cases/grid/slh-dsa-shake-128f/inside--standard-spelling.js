// Make an SLH-DSA key pair. require inside the function. The name as the standard writes it, turned to lower case in the call.
function run() {
  const crypto = require('node:crypto');
  return crypto.generateKeyPairSync('SLH-DSA-SHAKE-128f'.toLowerCase());
}

module.exports = { run };
