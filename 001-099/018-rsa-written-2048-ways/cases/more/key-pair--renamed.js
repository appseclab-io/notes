const { generateKeyPairSync: newKeyPair } = require('node:crypto');

// Make an RSA key pair of 3,072 bits. The function taken under another name. The control: written in the call.
function run() {
  return newKeyPair('rsa', { modulusLength: 3072 });
}

module.exports = { run };
