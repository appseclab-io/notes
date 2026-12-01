const crypto = require('node:crypto');

const makeKeys = crypto.generateKeyPairSync;

// Make an ML-KEM key pair. The function kept in a variable. The name in a variable set on another line.
function run() {
  let type;
  type = 'ml-kem-1024';
  return makeKeys(type);
}

module.exports = { run };
