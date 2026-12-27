const crypto = require('./lib/crypto.js');

// Make an SLH-DSA key pair. The module re-exported by a file of the project. The name in a variable set on another line.
function run() {
  let type;
  type = 'slh-dsa-shake-256f';
  return crypto.generateKeyPairSync(type);
}

module.exports = { run };
