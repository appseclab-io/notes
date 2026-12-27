const { generateKeyPairSync } = require('node:crypto');

// Make an SLH-DSA key pair. The function taken by name from the module. The control: the name written in the call.
function run() {
  return generateKeyPairSync('slh-dsa-shake-128f');
}

module.exports = { run };
