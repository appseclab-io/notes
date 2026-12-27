// Make an SLH-DSA key pair. require inside the function. The name as an item of a list of the file, by its index.
const SIGNATURES = ['slh-dsa-shake-128s', 'slh-dsa-shake-192s', 'slh-dsa-shake-256s'];

function run() {
  const crypto = require('node:crypto');
  return crypto.generateKeyPairSync(SIGNATURES[0]);
}

module.exports = { run };
