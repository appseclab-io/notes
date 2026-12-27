const crypto = require('node:crypto');

const { generateKeyPairSync } = crypto;

// Make an SLH-DSA key pair. The function taken by name on a later line. The name as an item of a list of the file, by its index.
const SIGNATURES = ['slh-dsa-shake-128s', 'slh-dsa-shake-192s', 'slh-dsa-shake-256s'];

function run() {
  return generateKeyPairSync(SIGNATURES[1]);
}

module.exports = { run };
