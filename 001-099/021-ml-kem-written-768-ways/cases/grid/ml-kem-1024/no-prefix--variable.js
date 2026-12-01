const crypto = require('crypto');

// Make an ML-KEM key pair. require('crypto'), without the node: prefix. The name in a variable set on another line.
function run() {
  let type;
  type = 'ml-kem-1024';
  return crypto.generateKeyPairSync(type);
}

module.exports = { run };
