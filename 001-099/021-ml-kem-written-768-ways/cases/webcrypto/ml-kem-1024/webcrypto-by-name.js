const { webcrypto } = require('node:crypto');

// Make an ML-KEM key pair through WebCrypto. webcrypto taken by name from the module. The control: the name written in the call.
function run() {
  return webcrypto.subtle.generateKey({ name: 'ML-KEM-1024' }, false, ['encapsulateBits', 'decapsulateBits']);
}

module.exports = { run };
