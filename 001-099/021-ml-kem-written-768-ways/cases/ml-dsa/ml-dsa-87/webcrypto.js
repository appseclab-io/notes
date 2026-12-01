const crypto = require('node:crypto');

// Make an ML-DSA key pair through WebCrypto. The control: crypto.subtle of require('node:crypto'). The control: the name written in the call.
function run() {
  return crypto.subtle.generateKey({ name: 'ML-DSA-87' }, false, ['sign', 'verify']);
}

module.exports = { run };
