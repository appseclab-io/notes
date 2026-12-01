const crypto = require('node:crypto');

// The lowest level is refused before any key is made.
function run({ requested }) {
  if (requested === 'ml-kem-512') throw new Error('refused');
  return crypto.generateKeyPairSync('ml-kem-1024');
}

module.exports = { run };
