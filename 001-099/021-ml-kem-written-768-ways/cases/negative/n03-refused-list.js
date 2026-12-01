const crypto = require('node:crypto');

// The two lower levels are the ones this service stopped making.
const REFUSED = ['ml-kem-512', 'ml-kem-768'];

function run({ requested }) {
  if (REFUSED.includes(requested)) throw new Error('refused');
  return crypto.generateKeyPairSync('ml-kem-1024');
}

module.exports = { run };
