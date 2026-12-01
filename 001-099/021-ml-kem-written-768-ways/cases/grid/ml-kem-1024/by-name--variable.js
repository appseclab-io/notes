const { generateKeyPairSync } = require('node:crypto');

// Make an ML-KEM key pair. The function taken by name from the module. The name in a variable set on another line.
function run() {
  let type;
  type = 'ml-kem-1024';
  return generateKeyPairSync(type);
}

module.exports = { run };
