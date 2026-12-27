const crypto = require('./lib/crypto.js');

// Make an SLH-DSA key pair. The module re-exported by a file of the project. The name as an item of a list of the file, by its index.
const SIGNATURES = ['slh-dsa-shake-128f', 'slh-dsa-shake-192f', 'slh-dsa-shake-256f'];

function run() {
  return crypto.generateKeyPairSync(SIGNATURES[0]);
}

module.exports = { run };
