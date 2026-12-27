// Make an SLH-DSA key pair. require inside the function. The name as two strings joined with +.
function run() {
  const crypto = require('node:crypto');
  return crypto.generateKeyPairSync('slh-dsa-shake-' + '128f');
}

module.exports = { run };
