const generateKeyPairSync = require('node:crypto').generateKeyPairSync;

// Make an ML-KEM key pair. The function as a property of the require call. The name in a parameter with a default value.
function run(_input, type = 'ml-kem-1024') {
  return generateKeyPairSync(type);
}

module.exports = { run };
