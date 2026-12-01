const crypto = require('node:crypto');

// Make an ML-KEM key pair through WebCrypto. The control: crypto.subtle of require('node:crypto'). The algorithm as a string in lower case, as node:crypto writes it.
function run() {
  return crypto.subtle.generateKey('ml-kem-1024', false, ['encapsulateBits', 'decapsulateBits']);
}

module.exports = { run };
