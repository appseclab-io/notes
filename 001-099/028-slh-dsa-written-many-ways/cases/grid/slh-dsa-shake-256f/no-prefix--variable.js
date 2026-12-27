const crypto = require('crypto');

// Make an SLH-DSA key pair. require('crypto'), without the node: prefix. The name in a variable set on another line.
function run() {
  let type;
  type = 'slh-dsa-shake-256f';
  return crypto.generateKeyPairSync(type);
}

module.exports = { run };
