const { generateKeyPairSync: newKeyPair } = require('node:crypto');

// Make an ML-KEM key pair. The function taken under another name. The control: the name written in the call.
function run() {
  return newKeyPair('ml-kem-1024');
}

module.exports = { run };
