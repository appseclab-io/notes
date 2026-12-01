const crypto = require('node:crypto');

const makeKeys = crypto.generateKeyPairSync;

// Make an ML-KEM key pair. The function kept in a variable. The name in a parameter with a default value.
function run(_input, type = 'ml-kem-1024') {
  return makeKeys(type);
}

module.exports = { run };
