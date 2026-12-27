const { generateKeyPairSync } = require('node:crypto');

// Make an SLH-DSA key pair. The function taken by name from the module. The name in a variable set on another line.
function run() {
  let type;
  type = 'slh-dsa-shake-192f';
  return generateKeyPairSync(type);
}

module.exports = { run };
