const crypto = require('node:crypto');

// Signs with whatever key arrives. The parameter set comes with the key.
function run({ data, dsaPrivateKey }) {
  return crypto.sign(null, data, dsaPrivateKey);
}

module.exports = { run };
