const generateKeyPairSync = require('node:crypto').generateKeyPairSync;

// Make an ML-KEM key pair. The function as a property of the require call. The name in a template literal, with the level as a number.
function run() {
  const level = 1024;
  return generateKeyPairSync(`ml-kem-${level}`);
}

module.exports = { run };
