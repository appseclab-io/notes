// Make an SLH-DSA key pair. require inside the function. The name as an item of a list of the file, by its index.
const SIGNATURES = ['slh-dsa-shake-128f', 'slh-dsa-shake-192f', 'slh-dsa-shake-256f'];

function run() {
  const crypto = require('node:crypto');
  return crypto.generateKeyPairSync(SIGNATURES[2]);
}

module.exports = { run };
