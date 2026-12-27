const crypto = require('crypto');

// Make an SLH-DSA key pair. require('crypto'), without the node: prefix. The name in a variable set on another line.
function run() {
  let type;
  type = 'slh-dsa-shake-128s';
  return crypto.generateKeyPairSync(type);
}

module.exports = { run };
