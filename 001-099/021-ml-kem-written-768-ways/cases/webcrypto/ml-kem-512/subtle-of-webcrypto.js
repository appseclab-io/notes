const { subtle } = require('node:crypto').webcrypto;

// Make an ML-KEM key pair through WebCrypto. subtle taken from webcrypto of the module. The control: the name written in the call.
function run() {
  return subtle.generateKey({ name: 'ML-KEM-512' }, false, ['encapsulateBits', 'decapsulateBits']);
}

module.exports = { run };
