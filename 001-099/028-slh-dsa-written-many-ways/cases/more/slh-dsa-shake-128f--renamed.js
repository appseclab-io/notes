const { generateKeyPairSync: newKeyPair } = require('node:crypto');

// Make an SLH-DSA key pair. The function taken under another name. The control: the name written in the call.
function run() {
  return newKeyPair('slh-dsa-shake-128f');
}

module.exports = { run };
