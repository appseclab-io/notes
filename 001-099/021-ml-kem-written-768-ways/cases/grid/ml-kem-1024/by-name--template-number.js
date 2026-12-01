const { generateKeyPairSync } = require('node:crypto');

// Make an ML-KEM key pair. The function taken by name from the module. The name in a template literal, with the level as a number.
function run() {
  const level = 1024;
  return generateKeyPairSync(`ml-kem-${level}`);
}

module.exports = { run };
