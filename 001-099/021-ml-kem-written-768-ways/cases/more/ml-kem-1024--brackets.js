const crypto = require('node:crypto');

// Make an ML-KEM key pair. The function reached with brackets. The control: the name written in the call.
function run() {
  return crypto['generateKeyPairSync']('ml-kem-1024');
}

module.exports = { run };
