const crypto = require('node:crypto');

// Make an ML-KEM key pair through WebCrypto. The control: crypto.subtle of require('node:crypto'). The algorithm as a string.
function run() {
  return crypto.subtle.generateKey('ML-KEM-1024', false, ['encapsulateBits', 'decapsulateBits']);
}

module.exports = { run };
