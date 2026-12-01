const crypto = require('node:crypto');

const makeKeys = crypto.generateKeyPairSync;

// Make an ML-KEM key pair. The function kept in a variable. The name in a template literal, with the level as a number.
function run() {
  const level = 1024;
  return makeKeys(`ml-kem-${level}`);
}

module.exports = { run };
