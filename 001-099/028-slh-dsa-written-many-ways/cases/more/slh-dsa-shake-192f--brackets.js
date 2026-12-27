const crypto = require('node:crypto');

// Make an SLH-DSA key pair. The function reached with brackets. The control: the name written in the call.
function run() {
  return crypto['generateKeyPairSync']('slh-dsa-shake-192f');
}

module.exports = { run };
