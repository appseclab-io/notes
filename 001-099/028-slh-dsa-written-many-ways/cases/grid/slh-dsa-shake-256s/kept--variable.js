const crypto = require('node:crypto');

const makeKeys = crypto.generateKeyPairSync;

// Make an SLH-DSA key pair. The function kept in a variable. The name in a variable set on another line.
function run() {
  let type;
  type = 'slh-dsa-shake-256s';
  return makeKeys(type);
}

module.exports = { run };
