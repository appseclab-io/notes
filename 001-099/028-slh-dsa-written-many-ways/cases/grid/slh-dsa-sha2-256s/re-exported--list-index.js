const crypto = require('./lib/crypto.js');

// Make an SLH-DSA key pair. The module re-exported by a file of the project. The name as an item of a list of the file, by its index.
const SIGNATURES = ['slh-dsa-sha2-128s', 'slh-dsa-sha2-192s', 'slh-dsa-sha2-256s'];

function run() {
  return crypto.generateKeyPairSync(SIGNATURES[2]);
}

module.exports = { run };
