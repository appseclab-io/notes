// Make an SLH-DSA key pair. require inside the function. The name in a constant of the file.
const SIGNATURE = 'slh-dsa-shake-192s';

function run() {
  const crypto = require('node:crypto');
  return crypto.generateKeyPairSync(SIGNATURE);
}

module.exports = { run };
