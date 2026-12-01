const crypto = require('./lib/crypto.js');

// Make an ML-KEM key pair. The module re-exported by a file of the project. The name in a variable set on another line.
function run() {
  let type;
  type = 'ml-kem-1024';
  return crypto.generateKeyPairSync(type);
}

module.exports = { run };
