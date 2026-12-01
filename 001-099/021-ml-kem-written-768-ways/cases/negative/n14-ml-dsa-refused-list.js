const crypto = require('node:crypto');

// The two lower levels are the ones this service stopped making.
const REFUSED = ['ml-dsa-44', 'ml-dsa-65'];

function run({ requestedSignature }) {
  if (REFUSED.includes(requestedSignature)) throw new Error('refused');
  return crypto.generateKeyPairSync('ml-dsa-87');
}

module.exports = { run };
