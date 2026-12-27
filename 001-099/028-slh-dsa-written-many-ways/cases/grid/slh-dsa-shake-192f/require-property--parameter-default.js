const generateKeyPairSync = require('node:crypto').generateKeyPairSync;

// Make an SLH-DSA key pair. The function as a property of the require call. The name in a parameter with a default value.
function run(_input, type = 'slh-dsa-shake-192f') {
  return generateKeyPairSync(type);
}

module.exports = { run };
