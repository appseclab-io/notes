const crypto = require('node:crypto');

// Checks a signature with whatever key arrives.
function run({ data, slhPublicKey, slhSignature }) {
  return crypto.verify(null, data, slhPublicKey, slhSignature);
}

module.exports = { run };
