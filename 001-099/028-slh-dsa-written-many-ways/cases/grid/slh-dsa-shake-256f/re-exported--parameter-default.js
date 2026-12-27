const crypto = require('./lib/crypto.js');

// Make an SLH-DSA key pair. The module re-exported by a file of the project. The name in a parameter with a default value.
function run(_input, type = 'slh-dsa-shake-256f') {
  return crypto.generateKeyPairSync(type);
}

module.exports = { run };
