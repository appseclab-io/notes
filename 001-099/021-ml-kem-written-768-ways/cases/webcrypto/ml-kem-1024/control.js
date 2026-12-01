const crypto = require('node:crypto');

// Make an ML-KEM key pair through WebCrypto. The control: crypto.subtle of require('node:crypto'). The control: the name written in the call.
function run() {
  return crypto.subtle.generateKey({ name: 'ML-KEM-1024' }, false, ['encapsulateBits', 'decapsulateBits']);
}

module.exports = { run };
