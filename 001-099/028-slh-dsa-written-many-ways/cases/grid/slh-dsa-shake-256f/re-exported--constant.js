const crypto = require('./lib/crypto.js');

// Make an SLH-DSA key pair. The module re-exported by a file of the project. The name in a constant of the file.
const SIGNATURE = 'slh-dsa-shake-256f';

function run() {
  return crypto.generateKeyPairSync(SIGNATURE);
}

module.exports = { run };
