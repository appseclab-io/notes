// Make an SLH-DSA key pair. require inside the function. The name returned by a function of the file.
function signatureName() {
  return 'slh-dsa-shake-192f';
}

function run() {
  const crypto = require('node:crypto');
  return crypto.generateKeyPairSync(signatureName());
}

module.exports = { run };
