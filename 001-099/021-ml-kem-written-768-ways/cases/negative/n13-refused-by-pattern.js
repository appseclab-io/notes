const crypto = require('node:crypto');

// The two lower levels, as a pattern.
const LOW = /^ml-kem-(512|768)$/;

function run({ requested }) {
  if (LOW.test(requested)) throw new Error('refused');
  return crypto.generateKeyPairSync('ml-kem-1024');
}

module.exports = { run };
