const { generateKeyPairSync } = require('node:crypto');

// Make an SLH-DSA key pair. The function taken by name from the module. The name in a template literal, with the level as a number.
function run() {
  const level = 192;
  return generateKeyPairSync(`slh-dsa-shake-${level}s`);
}

module.exports = { run };
