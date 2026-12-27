const crypto = require('node:crypto');

const { generateKeyPairSync } = crypto;

// Make an SLH-DSA key pair. The function taken by name on a later line. The name in a template literal, with the level as a number.
function run() {
  const level = 256;
  return generateKeyPairSync(`slh-dsa-shake-${level}f`);
}

module.exports = { run };
