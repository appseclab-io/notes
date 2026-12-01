const generateKeyPairSync = require('node:crypto').generateKeyPairSync;

// Make an ML-KEM key pair. The function as a property of the require call. The name in a variable set on another line.
function run() {
  let type;
  type = 'ml-kem-1024';
  return generateKeyPairSync(type);
}

module.exports = { run };
