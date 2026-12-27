const crypto = require('node:crypto');

// Make an SLH-DSA key pair. The control: const crypto = require('node:crypto'). The name as an item of a list of the file, by its index.
const SIGNATURES = ['slh-dsa-sha2-128s', 'slh-dsa-sha2-192s', 'slh-dsa-sha2-256s'];

function run() {
  return crypto.generateKeyPairSync(SIGNATURES[1]);
}

module.exports = { run };
