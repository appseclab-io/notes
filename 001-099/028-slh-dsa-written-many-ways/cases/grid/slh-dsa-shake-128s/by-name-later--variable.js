const crypto = require('node:crypto');

const { generateKeyPairSync } = crypto;

// Make an SLH-DSA key pair. The function taken by name on a later line. The name in a variable set on another line.
function run() {
  let type;
  type = 'slh-dsa-shake-128s';
  return generateKeyPairSync(type);
}

module.exports = { run };
