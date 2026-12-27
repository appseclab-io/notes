const crypto = require('node:crypto');

const makeKeys = crypto.generateKeyPairSync;

// Make an SLH-DSA key pair. The function kept in a variable. The name in a template literal, with the level as a number.
function run() {
  const level = 256;
  return makeKeys(`slh-dsa-shake-${level}s`);
}

module.exports = { run };
