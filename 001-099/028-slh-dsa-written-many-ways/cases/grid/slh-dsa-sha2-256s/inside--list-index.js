// Make an SLH-DSA key pair. require inside the function. The name as an item of a list of the file, by its index.
const SIGNATURES = ['slh-dsa-sha2-128s', 'slh-dsa-sha2-192s', 'slh-dsa-sha2-256s'];

function run() {
  const crypto = require('node:crypto');
  return crypto.generateKeyPairSync(SIGNATURES[2]);
}

module.exports = { run };
