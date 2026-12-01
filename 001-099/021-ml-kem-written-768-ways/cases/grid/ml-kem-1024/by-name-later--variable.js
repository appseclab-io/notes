const crypto = require('node:crypto');

const { generateKeyPairSync } = crypto;

// Make an ML-KEM key pair. The function taken by name on a later line. The name in a variable set on another line.
function run() {
  let type;
  type = 'ml-kem-1024';
  return generateKeyPairSync(type);
}

module.exports = { run };
