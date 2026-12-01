const crypto = require('node:crypto');

// Encapsulates to whatever key arrives. The parameter set comes with the key.
function run({ kemPublicKey }) {
  return crypto.encapsulate(kemPublicKey);
}

module.exports = { run };
